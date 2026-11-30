package session

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncore"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

const (
	networksetupPath       = "/usr/sbin/networksetup"
	routePath              = "/sbin/route"
	scutilPath             = "/usr/sbin/scutil"
	dscacheutilPath        = "/usr/bin/dscacheutil"
	killallPath            = "/usr/bin/killall"
	dnsHandoffModeScutil   = "scutil"
	dnsHandoffModeFallback = "networksetup"
)

var (
	defaultRouteGetSession = func() ([]byte, error) {
		return execCommand(routePath, "-n", "get", "default").CombinedOutput()
	}
	networkServiceOrderSession = func() ([]byte, error) {
		return execCommand(networksetupPath, "-listnetworkserviceorder").CombinedOutput()
	}
	networkDNSServersSession = func(service string) ([]byte, error) {
		return execCommand(networksetupPath, "-getdnsservers", service).CombinedOutput()
	}
	setDNSServersPrivilegedSession = func(launchMode, logPath string, maxLines int, service string, servers []string) error {
		if launchMode == config.LaunchModeHelper {
			if len(servers) == 0 {
				servers = []string{"Empty"}
			}
			return vpncore.RunNetworkSetup(vpncore.DefaultServiceConfig(), service, servers)
		}
		args := []string{"-setdnsservers", service}
		if len(servers) == 0 {
			args = append(args, "Empty")
		} else {
			args = append(args, servers...)
		}
		return runPrivilegedLoggedCommand(launchMode, logPath, maxLines, append([]string{networksetupPath}, args...))
	}
	runScutilPrivilegedSession = func(launchMode, logPath string, maxLines int, stdinData string) error {
		if launchMode == config.LaunchModeHelper {
			return vpncore.RunSCUtil(vpncore.DefaultServiceConfig(), stdinData)
		}
		return runPrivilegedLoggedCommandWithInput(launchMode, logPath, maxLines, []string{scutilPath}, stdinData)
	}
	flushMacOSDNSCacheSession = func() {
		_, _ = execCommand(dscacheutilPath, "-flushcache").CombinedOutput()
		_, _ = execCommand(killallPath, "-HUP", "mDNSResponder").CombinedOutput()
	}
	restartWebKitNetworkingSession = func() {
		_, _ = execCommand(killallPath, "-9", "com.apple.WebKit.Networking").CombinedOutput()
	}
	dnsHandoffGOOS              = runtime.GOOS
	dnsHandoffCyclePauseSession = 200 * time.Millisecond
)

var (
	defaultInterfacePattern     = regexp.MustCompile(`(?m)^\s*interface:\s+(\S+)\s*$`)
	networkServiceNamePattern   = regexp.MustCompile(`^\((?:\d+|\*)\)\s+(.+)$`)
	networkServiceDevicePattern = regexp.MustCompile(`^\(Hardware Port: .*?, Device: ([^)]+)\)$`)
)

func applySystemDNSHandoff(current *CurrentSession, options StartOptions) error {
	if !shouldApplySystemDNSHandoff(current.Mode, options) {
		return nil
	}

	dnsServers := normalizeDNSServerList(options.SystemDNSServers)
	if len(dnsServers) == 0 {
		return fmt.Errorf("no system DNS servers configured for DNS handoff")
	}

	// A scoped TUN resolver alone leaves macOS's primary resolver on the LAN.
	// Update the primary network service without changing overlay search domains.
	if err := applyNetworkServiceDNSHandoff(current, dnsServers); err == nil {
		flushWebKitNetworkingIfEnabled(current, options)
		return nil
	} else {
		appendSessionLog(*current, logLevelWarn, "dns_handoff_networksetup_failed interface=%s err=%v\n", strings.TrimSpace(options.InterfaceName), err)
		if fallbackErr := applyScutilDNSHandoff(current, options, dnsServers); fallbackErr != nil {
			return fmt.Errorf("network service DNS handoff failed: %v; scutil fallback failed: %w", err, fallbackErr)
		}
	}
	flushWebKitNetworkingIfEnabled(current, options)
	return nil
}

// flushWebKitNetworkingIfEnabled flushes the macOS DNS cache and restarts
// com.apple.WebKit.Networking (which Safari respawns transparently without
// closing tabs) immediately after DNS handoff succeeds when enabled via
// dns.flush_webkit_networking.
func flushWebKitNetworkingIfEnabled(current *CurrentSession, options StartOptions) {
	if !options.FlushWebKitNetworking {
		return
	}
	FlushWebKitNetworking(current.LogPath, current.LogMaxLines)
}

// FlushWebKitNetworking flushes the macOS DNS cache and restarts
// com.apple.WebKit.Networking on Darwin, logging [info] webkit_networking_flush_ok
// to logPath when non-empty. Safe to call after either egress or overlay reconnects.
func FlushWebKitNetworking(logPath string, maxLines int) {
	if runtime.GOOS != "darwin" {
		return
	}
	flushMacOSDNSCacheSession()
	restartWebKitNetworkingSession()
	if strings.TrimSpace(logPath) != "" {
		appendSessionLogPath(logPath, maxLines, logLevelInfo, "webkit_networking_flush_ok\n")
	}
}

// SystemDNSHealResult summarizes one non-disruptive macOS system DNS recovery pass.
type SystemDNSHealResult struct {
	Applied bool
	Method  string
	Service string
	Target  []string
	Bounce  string
}

// CurrentServiceDNSServers inspects the active macOS DNS servers configured on
// the named network service (e.g. "Wi-Fi").
func CurrentServiceDNSServers(service string) ([]string, bool, error) {
	return currentDNSServers(strings.TrimSpace(service))
}

var dnsHandoffBounceCandidates = []string{"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}

func pickDNSHandoffBounceServer(target []string, routeExcludes []string) string {
	targetSet := make(map[string]struct{}, len(target))
	for _, s := range normalizeDNSServerList(target) {
		targetSet[s] = struct{}{}
	}
	var excluded []netip.Prefix
	for _, raw := range routeExcludes {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			excluded = append(excluded, pfx)
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			unmapped := addr.Unmap()
			excluded = append(excluded, netip.PrefixFrom(unmapped, unmapped.BitLen()))
		}
	}
	for _, cand := range dnsHandoffBounceCandidates {
		if _, exists := targetSet[cand]; exists {
			continue
		}
		addr, err := netip.ParseAddr(cand)
		if err != nil {
			continue
		}
		blocked := false
		for _, pfx := range excluded {
			if pfx.Contains(addr) {
				blocked = true
				break
			}
		}
		if !blocked {
			return cand
		}
	}
	return ""
}

// HealSystemDNSHandoff repairs macOS system DNS resolution for an active TUN
// session without restarting sing-box, bouncing utun, or dropping connections.
//
// It heals two failure modes:
//  1. DNS handoff drift (another NE or Wi-Fi roam cleared/changed the service's
//     DNS servers): re-applies current.DNSHandoffServers directly.
//  2. Wedged mDNSResponder per-qname UDP querier socket (EAGAIN / errno 35 after
//     an NETransparentProxyProvider / NEFlowDivert teardown such as toggling
//     AdGuard DNS Protection): cycles the DNS service briefly through a safe,
//     non-excluded public IPv4 bounce resolver (still captured inside utun by
//     sing-box's hijack-dns rule so zero queries leak to LAN DHCP) and restores
//     current.DNSHandoffServers, forcing configd -> mDNSResponder to conclude
//     the stale DNS service and drop stranded UDP sockets.
func HealSystemDNSHandoff(ctx context.Context, current CurrentSession, routeExcludes []string) (SystemDNSHealResult, error) {
	if dnsHandoffGOOS != "darwin" {
		return SystemDNSHealResult{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Pass maxLines=0 to appendSessionLogPath / privileged runners so live
	// sing-box session log inodes are never rotated or unlinked mid-session.
	logInfo := func(format string, args ...any) {
		appendSessionLogPath(current.LogPath, 0, logLevelInfo, format, args...)
	}
	logWarn := func(format string, args ...any) {
		appendSessionLogPath(current.LogPath, 0, logLevelWarn, format, args...)
	}
	pause := func() {
		if dnsHandoffCyclePauseSession <= 0 {
			return
		}
		t := time.NewTimer(dnsHandoffCyclePauseSession)
		defer t.Stop()
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}

	expected := normalizeDNSServerList(current.DNSHandoffServers)
	if len(expected) == 0 {
		flushMacOSDNSCacheSession()
		logInfo("dns_self_heal_ok method=cache_flush\n")
		return SystemDNSHealResult{Applied: true, Method: "cache_flush"}, nil
	}

	switch {
	case current.DNSHandoffMode == dnsHandoffModeScutil || strings.TrimSpace(current.DNSHandoffServiceID) != "":
		serviceID := strings.TrimSpace(current.DNSHandoffServiceID)
		iface := strings.TrimSpace(current.DNSHandoffInterface)
		if serviceID == "" || iface == "" {
			flushMacOSDNSCacheSession()
			logInfo("dns_self_heal_ok method=cache_flush reason=missing_scutil_target\n")
			return SystemDNSHealResult{Applied: true, Method: "cache_flush", Target: expected}, nil
		}
		bounce := pickDNSHandoffBounceServer(expected, routeExcludes)
		logInfo("dns_self_heal_begin method=scutil_cycle service_id=%s interface=%s bounce=%s target=%s\n", serviceID, iface, bounce, strings.Join(expected, ","))
		if bounce != "" {
			if err := runScutilPrivilegedSession(current.LaunchMode, current.LogPath, 0, buildScutilApplyInput(serviceID, iface, "", []string{bounce})); err != nil {
				logWarn("dns_self_heal_failed method=scutil_cycle stage=bounce service_id=%s err=%v\n", serviceID, err)
				return SystemDNSHealResult{}, err
			}
			pause()
		}
		if err := runScutilPrivilegedSession(current.LaunchMode, current.LogPath, 0, buildScutilApplyInput(serviceID, iface, "", expected)); err != nil {
			logWarn("dns_self_heal_failed method=scutil_cycle stage=restore service_id=%s err=%v\n", serviceID, err)
			return SystemDNSHealResult{}, err
		}
		flushMacOSDNSCacheSession()
		logInfo("dns_self_heal_ok method=scutil_cycle service_id=%s bounce=%s target=%s\n", serviceID, bounce, strings.Join(expected, ","))
		return SystemDNSHealResult{
			Applied: true,
			Method:  "scutil_cycle",
			Service: serviceID,
			Target:  expected,
			Bounce:  bounce,
		}, nil

	case strings.TrimSpace(current.DNSHandoffService) != "":
		service := strings.TrimSpace(current.DNSHandoffService)
		actual, isAuto, readErr := currentDNSServers(service)
		drifted := readErr == nil && (isAuto || !slices.Equal(normalizeDNSServerList(actual), expected))
		if drifted {
			logInfo("dns_self_heal_begin method=networksetup_reapply service=%s target=%s\n", service, strings.Join(expected, ","))
			if err := setDNSServersPrivilegedSession(current.LaunchMode, current.LogPath, 0, service, expected); err != nil {
				logWarn("dns_self_heal_failed method=networksetup_reapply service=%s err=%v\n", service, err)
				return SystemDNSHealResult{}, err
			}
			flushMacOSDNSCacheSession()
			logInfo("dns_self_heal_ok method=networksetup_reapply service=%s target=%s\n", service, strings.Join(expected, ","))
			return SystemDNSHealResult{
				Applied: true,
				Method:  "networksetup_reapply",
				Service: service,
				Target:  expected,
			}, nil
		}

		bounce := pickDNSHandoffBounceServer(expected, routeExcludes)
		if bounce == "" {
			flushMacOSDNSCacheSession()
			logInfo("dns_self_heal_ok method=cache_flush service=%s reason=no_bounce_candidate\n", service)
			return SystemDNSHealResult{Applied: true, Method: "cache_flush", Service: service, Target: expected}, nil
		}
		logInfo("dns_self_heal_begin method=networksetup_cycle service=%s bounce=%s target=%s\n", service, bounce, strings.Join(expected, ","))
		if err := setDNSServersPrivilegedSession(current.LaunchMode, current.LogPath, 0, service, []string{bounce}); err != nil {
			logWarn("dns_self_heal_failed method=networksetup_cycle stage=bounce service=%s err=%v\n", service, err)
			return SystemDNSHealResult{}, err
		}
		pause()
		// Always restore the configured target servers even if ctx canceled during pause.
		if err := setDNSServersPrivilegedSession(current.LaunchMode, current.LogPath, 0, service, expected); err != nil {
			logWarn("dns_self_heal_failed method=networksetup_cycle stage=restore service=%s err=%v\n", service, err)
			return SystemDNSHealResult{}, err
		}
		flushMacOSDNSCacheSession()
		logInfo("dns_self_heal_ok method=networksetup_cycle service=%s bounce=%s target=%s\n", service, bounce, strings.Join(expected, ","))
		return SystemDNSHealResult{
			Applied: true,
			Method:  "networksetup_cycle",
			Service: service,
			Target:  expected,
			Bounce:  bounce,
		}, nil

	default:
		flushMacOSDNSCacheSession()
		logInfo("dns_self_heal_ok method=cache_flush reason=no_handoff_service\n")
		return SystemDNSHealResult{Applied: true, Method: "cache_flush", Target: expected}, nil
	}
}

func applyScutilDNSHandoff(current *CurrentSession, options StartOptions, dnsServers []string) error {
	interfaceName := strings.TrimSpace(options.InterfaceName)
	if interfaceName == "" {
		return fmt.Errorf("missing tun interface name")
	}
	tunnelIPv4 := firstTunnelIPv4Address(options.TunAddresses)
	if tunnelIPv4 == "" {
		return fmt.Errorf("missing tun IPv4 address")
	}
	serviceID := dnsHandoffServiceID(current.ID)
	stdinData := buildScutilApplyInput(serviceID, interfaceName, tunnelIPv4, dnsServers)
	appendSessionLog(*current, logLevelInfo, "dns_handoff_apply_begin method=%s interface=%s target=%s search=none\n", dnsHandoffModeScutil, interfaceName, strings.Join(dnsServers, ","))
	if err := runScutilPrivilegedSession(current.LaunchMode, current.LogPath, current.LogMaxLines, stdinData); err != nil {
		appendSessionLog(*current, logLevelError, "dns_handoff_apply_failed method=%s interface=%s err=%v\n", dnsHandoffModeScutil, interfaceName, err)
		return err
	}
	appendSessionLog(*current, logLevelInfo, "dns_handoff_apply_ok method=%s interface=%s service_id=%s target=%s\n", dnsHandoffModeScutil, interfaceName, serviceID, strings.Join(dnsServers, ","))

	current.DNSHandoffMode = dnsHandoffModeScutil
	current.DNSHandoffService = ""
	current.DNSHandoffServiceID = serviceID
	current.DNSHandoffInterface = interfaceName
	current.DNSHandoffServers = append([]string(nil), dnsServers...)
	current.DNSHandoffRestoreServers = nil
	current.DNSHandoffRestoreAuto = false
	return nil
}

func applyNetworkServiceDNSHandoff(current *CurrentSession, dnsServers []string) error {
	device, err := currentDefaultInterface()
	if err != nil {
		return err
	}

	service, err := currentNetworkService(device)
	if err != nil {
		return err
	}

	restoreServers, restoreAuto, err := currentDNSServers(service)
	if err != nil {
		return err
	}

	appendSessionLog(*current, logLevelInfo, "dns_handoff_apply_begin method=%s service=%s target=%s restore=%s\n", dnsHandoffModeFallback, service, strings.Join(dnsServers, ","), formatRestoreServers(restoreServers, restoreAuto))
	if err := setDNSServersPrivilegedSession(current.LaunchMode, current.LogPath, current.LogMaxLines, service, dnsServers); err != nil {
		appendSessionLog(*current, logLevelError, "dns_handoff_apply_failed method=%s service=%s target=%s err=%v\n", dnsHandoffModeFallback, service, strings.Join(dnsServers, ","), err)
		return err
	}
	appendSessionLog(*current, logLevelInfo, "dns_handoff_apply_ok method=%s service=%s target=%s\n", dnsHandoffModeFallback, service, strings.Join(dnsServers, ","))

	current.DNSHandoffMode = dnsHandoffModeFallback
	current.DNSHandoffService = service
	current.DNSHandoffServiceID = ""
	current.DNSHandoffInterface = ""
	current.DNSHandoffServers = append([]string(nil), dnsServers...)
	current.DNSHandoffRestoreServers = append([]string(nil), restoreServers...)
	current.DNSHandoffRestoreAuto = restoreAuto
	return nil
}

func restoreSystemDNSHandoff(current CurrentSession) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	if len(current.DNSHandoffServers) == 0 {
		return nil
	}

	switch {
	case current.DNSHandoffMode == dnsHandoffModeScutil || strings.TrimSpace(current.DNSHandoffServiceID) != "":
		serviceID := strings.TrimSpace(current.DNSHandoffServiceID)
		if serviceID == "" {
			return nil
		}
		appendSessionLog(current, logLevelInfo, "dns_handoff_restore_begin method=%s interface=%s service_id=%s\n", dnsHandoffModeScutil, current.DNSHandoffInterface, serviceID)
		if err := runScutilPrivilegedSession(current.LaunchMode, current.LogPath, current.LogMaxLines, buildScutilRemoveInput(serviceID)); err != nil {
			appendSessionLog(current, logLevelError, "dns_handoff_restore_failed method=%s service_id=%s err=%v\n", dnsHandoffModeScutil, serviceID, err)
			return err
		}
		appendSessionLog(current, logLevelInfo, "dns_handoff_restore_ok method=%s service_id=%s\n", dnsHandoffModeScutil, serviceID)
		return nil
	case strings.TrimSpace(current.DNSHandoffService) != "":
		appendSessionLog(current, logLevelInfo, "dns_handoff_restore_begin method=%s service=%s restore=%s\n", dnsHandoffModeFallback, current.DNSHandoffService, formatRestoreServers(current.DNSHandoffRestoreServers, current.DNSHandoffRestoreAuto))
		servers := append([]string(nil), current.DNSHandoffRestoreServers...)
		if current.DNSHandoffRestoreAuto {
			servers = nil
		}
		if err := setDNSServersPrivilegedSession(current.LaunchMode, current.LogPath, current.LogMaxLines, current.DNSHandoffService, servers); err != nil {
			appendSessionLog(current, logLevelError, "dns_handoff_restore_failed method=%s service=%s err=%v\n", dnsHandoffModeFallback, current.DNSHandoffService, err)
			return err
		}
		appendSessionLog(current, logLevelInfo, "dns_handoff_restore_ok method=%s service=%s\n", dnsHandoffModeFallback, current.DNSHandoffService)
		return nil
	default:
		return nil
	}
}

func shouldApplySystemDNSHandoff(mode string, options StartOptions) bool {
	if os.Getenv("VLESS_TUN_ENABLE_DNS_HANDOFF") == "0" {
		return false
	}
	// Apply system DNS handoff on macOS TUN starts whenever system DNS servers
	// are configured (both standalone and with corporate overlay DNS) so
	// mDNSResponder routes lookups into the TUN instead of leaking to a LAN
	// DHCP resolver on en0 (which can also return geo-poisoned IPs).
	return runtime.GOOS == "darwin" && mode == config.RenderModeTun && len(normalizeDNSServerList(options.SystemDNSServers)) > 0
}

func normalizeDNSServerList(values []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() == nil {
			continue
		}
		value = ip.String()
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func normalizeDNSDomainList(values []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func firstTunnelIPv4Address(addresses []string) string {
	for _, address := range addresses {
		address = strings.TrimSpace(address)
		if address == "" {
			continue
		}
		host := address
		if idx := strings.Index(host, "/"); idx >= 0 {
			host = host[:idx]
		}
		ip := net.ParseIP(strings.TrimSpace(host))
		if ip == nil || ip.To4() == nil {
			continue
		}
		return ip.String()
	}
	return ""
}

func dnsHandoffServiceID(sessionID string) string {
	sum := sha1.Sum([]byte("vless-tun:dns-handoff:" + strings.TrimSpace(sessionID)))
	token := strings.ToUpper(hex.EncodeToString(sum[:16]))
	return fmt.Sprintf("%s-%s-%s-%s-%s", token[0:8], token[8:12], token[12:16], token[16:20], token[20:32])
}

func buildScutilApplyInput(serviceID, interfaceName, tunnelIPv4 string, dnsServers []string) string {
	var b strings.Builder
	b.WriteString("d.init\n")
	fmt.Fprintf(&b, "d.add ConfirmedServiceID %s\n", serviceID)
	fmt.Fprintf(&b, "d.add InterfaceName %s\n", interfaceName)
	b.WriteString("d.add ServerAddresses *")
	for _, server := range dnsServers {
		fmt.Fprintf(&b, " %s", server)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "set State:/Network/Service/%s/DNS\n", serviceID)
	if tunnelIPv4 != "" {
		b.WriteString("d.init\n")
		fmt.Fprintf(&b, "d.add Addresses * %s\n", tunnelIPv4)
		fmt.Fprintf(&b, "d.add InterfaceName %s\n", interfaceName)
		fmt.Fprintf(&b, "d.add Router %s\n", tunnelIPv4)
		fmt.Fprintf(&b, "set State:/Network/Service/%s/IPv4\n", serviceID)
	}
	return b.String()
}

func buildScutilRemoveInput(serviceID string) string {
	return fmt.Sprintf("remove State:/Network/Service/%s/DNS\nremove State:/Network/Service/%s/IPv4\n", serviceID, serviceID)
}

func currentDefaultInterface() (string, error) {
	out, err := defaultRouteGetSession()
	if err != nil {
		return "", fmt.Errorf("route default lookup: %w", err)
	}
	return parseDefaultInterface(string(out))
}

func currentNetworkService(device string) (string, error) {
	out, err := networkServiceOrderSession()
	if err != nil {
		return "", fmt.Errorf("network service order: %w", err)
	}
	return parseNetworkServiceOrder(string(out), device)
}

func currentDNSServers(service string) ([]string, bool, error) {
	out, err := networkDNSServersSession(service)
	if err != nil {
		return nil, false, fmt.Errorf("get dns servers for %s: %w", service, err)
	}
	return parseDNSServers(string(out), service)
}

func parseDefaultInterface(output string) (string, error) {
	matches := defaultInterfacePattern.FindStringSubmatch(output)
	if len(matches) != 2 {
		return "", fmt.Errorf("default interface not found in route output")
	}
	return strings.TrimSpace(matches[1]), nil
}

func parseNetworkServiceOrder(output, device string) (string, error) {
	device = strings.TrimSpace(device)
	if device == "" {
		return "", fmt.Errorf("network device is required")
	}

	var currentService string
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if matches := networkServiceNamePattern.FindStringSubmatch(line); len(matches) == 2 {
			currentService = strings.TrimSpace(matches[1])
			continue
		}
		if matches := networkServiceDevicePattern.FindStringSubmatch(line); len(matches) == 2 && currentService != "" {
			if strings.TrimSpace(matches[1]) == device {
				return currentService, nil
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan network service order: %w", err)
	}
	return "", fmt.Errorf("network service for device %s not found", device)
}

func parseDNSServers(output, service string) ([]string, bool, error) {
	var lines []string
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, false, fmt.Errorf("scan dns servers for %s: %w", service, err)
	}
	if len(lines) == 0 {
		return nil, true, nil
	}
	if strings.Contains(lines[0], "There aren't any DNS Servers set on") {
		return nil, true, nil
	}
	return lines, false, nil
}

func runPrivilegedLoggedCommand(launchMode, logPath string, maxLines int, command []string) error {
	return runPrivilegedLoggedCommandWithInput(launchMode, logPath, maxLines, command, "")
}

func runPrivilegedLoggedCommandWithInput(launchMode, logPath string, maxLines int, command []string, stdinData string) error {
	if len(command) == 0 {
		return fmt.Errorf("missing privileged command")
	}

	switch launchMode {
	case config.LaunchModeHelper:
		return fmt.Errorf("helper mode requires a typed vpn-core DNS action")
	case config.LaunchModeDirect:
		return runLoggedCommand(command, stdinData, logPath, maxLines)
	case config.LaunchModeSudo:
		if err := ensureSudo(); err != nil {
			return fmt.Errorf("sudo authentication: %w", err)
		}
		return runLoggedCommand(append([]string{"sudo"}, command...), stdinData, logPath, maxLines)
	default:
		return fmt.Errorf("system DNS handoff is unsupported for launch mode %q", launchMode)
	}
}

func runLoggedCommand(command []string, stdinData, logPath string, maxLines int) error {
	logFile, err := openSessionLog(logPath, maxLines)
	if err != nil {
		return err
	}
	defer logFile.Close()

	cmd := execCommand(command[0], command[1:]...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if stdinData != "" {
		cmd.Stdin = strings.NewReader(stdinData)
	}
	return cmd.Run()
}

func formatRestoreServers(servers []string, automatic bool) string {
	if automatic {
		return "automatic"
	}
	if len(servers) == 0 {
		return "none"
	}
	return strings.Join(servers, ",")
}

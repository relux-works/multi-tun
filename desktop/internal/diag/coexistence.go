package diag

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Finding codes emitted by EvaluateCoexistence.
const (
	FindingAdGuardTunnelBinaryFiltered = "adguard_tunnel_binary_filtered"
	FindingAdGuardAgentBinaryFiltered  = "adguard_agent_binary_filtered"
	FindingAdGuardDNSProxyConflict     = "adguard_dns_proxy_conflict"
	FindingAdGuardSafariDoubleFilter   = "adguard_safari_double_filtering"
	FindingAdGuardPACConflict          = "adguard_pac_conflict"
	FindingDNSHandoffDrift             = "dns_handoff_drift"
	FindingDNSResolverWedged           = "dns_resolver_wedged"
)

// GenericCanaryDNSBlockDomain is a vendor-neutral ad-tracker domain included in
// standard DNS blocklists, used strictly as a read-only probe to determine
// whether a third-party DNS proxy is actively sinkholing port-53 queries to
// 0.0.0.0 / ::.
const GenericCanaryDNSBlockDomain = "ad.doubleclick.net"

// NetworkExtensionInfo describes one macOS Network Extension entry from
// `systemextensionsctl list`.
type NetworkExtensionInfo struct {
	BundleID string `json:"bundle_id"`
	TeamID   string `json:"team_id,omitempty"`
	Version  string `json:"version,omitempty"`
	Name     string `json:"name,omitempty"`
	Enabled  bool   `json:"enabled"`
	Active   bool   `json:"active"`
	State    string `json:"state,omitempty"`
	Kind     string `json:"kind,omitempty"`
}

// AdGuardCoexistence summarizes read-only AdGuard for Mac / Safari coexistence
// telemetry. No credentials, license keys, certificates, or browsing history
// are ever inspected or emitted.
type AdGuardCoexistence struct {
	Installed              bool     `json:"installed"`
	NetworkExtensionActive bool     `json:"network_extension_active"`
	FilteringEnabled       bool     `json:"filtering_enabled,omitempty"`
	NetworkServiceMode     string   `json:"network_service_mode,omitempty"`
	StealthEnabled         bool     `json:"stealth_enabled,omitempty"`
	StealthStripURL        bool     `json:"stealth_strip_url,omitempty"`
	DNSProtectionActive    bool     `json:"dns_protection_active"`
	DNSEnabledFilters      []string `json:"dns_enabled_filters,omitempty"`
	SinkholedDomains       []string `json:"sinkholed_domains,omitempty"`
	FilteredTunnelApps     []string `json:"filtered_tunnel_apps,omitempty"`
	FilteredAgentApps      []string `json:"filtered_agent_apps,omitempty"`
	SafariExtensionRunning bool     `json:"safari_extension_running"`
	SafariDoubleFiltering  bool     `json:"safari_double_filtering"`
	PACActive              bool     `json:"pac_active"`
	PACURL                 string   `json:"pac_url,omitempty"`
	PACConflict            bool     `json:"pac_conflict"`
	Error                  string   `json:"error,omitempty"`
}

// CoexistenceFinding represents one actionable third-party network extension or
// content-filter compatibility observation.
type CoexistenceFinding struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"` // "warn" or "fail"
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// CoexistenceHealth reports third-party macOS Network Extensions and content
// filter coexistence posture alongside WaveTun.
type CoexistenceHealth struct {
	Available               bool                   `json:"available"`
	NetworkExtensions       []NetworkExtensionInfo `json:"network_extensions,omitempty"`
	AdGuard                 *AdGuardCoexistence    `json:"adguard,omitempty"`
	DNSHandoffService       string                 `json:"dns_handoff_service,omitempty"`
	DNSHandoffExpected      []string               `json:"dns_handoff_expected,omitempty"`
	DNSHandoffActual        []string               `json:"dns_handoff_actual,omitempty"`
	DNSHandoffDrifted       bool                   `json:"dns_handoff_drifted,omitempty"`
	UnresolvedCriticalHosts []string               `json:"unresolved_critical_hosts,omitempty"`
	Findings                []CoexistenceFinding   `json:"findings,omitempty"`
	Error                   string                 `json:"error,omitempty"`
}

// AdGuardFilteredApp captures one process-filtering rule entry from AdGuard's
// non-secret preference structure.
type AdGuardFilteredApp struct {
	Enabled      bool
	ProcessNames []string
	BundleIDs    []string
}

// AdGuardPrefsSnapshot holds strictly allowlisted non-secret preference fields
// decoded from AdGuard for Mac's preferences plist.
type AdGuardPrefsSnapshot struct {
	Present                 bool
	FilteringEnabled        bool
	NetworkServiceType      int // 0=network_extension, 1=automatic_proxy
	StealthEnabled          bool
	StealthStripURL         bool
	DNSFilteringEnabled     *bool
	DNSProxyActiveProtocols map[string]int
	FilteredApps            []AdGuardFilteredApp
}

// CoexistenceSnapshot is the pure, host-I/O-free input consumed by
// EvaluateCoexistence so all classification logic can be tested deterministically.
type CoexistenceSnapshot struct {
	Available             bool
	SystemExtensionsRaw   string
	SystemExtensionsError string
	ScutilProxyRaw        string
	ProcessCommandsRaw    string
	AdGuardPrefs          AdGuardPrefsSnapshot
	AdGuardPrefsError     string
	AdGuardDNSFilters     []string
	// DNSProbeResults maps domain -> resolved IPs (nil/empty if lookup failed).
	// A domain whose non-empty answers are all unspecified (0.0.0.0 / ::) is
	// classified as actively sinkholed.
	DNSProbeResults map[string][]netip.Addr
	// CanaryProbed indicates whether GenericCanaryDNSBlockDomain was probed live.
	CanaryProbed bool
	// CanarySinkholed indicates GenericCanaryDNSBlockDomain resolved to 0.0.0.0/::.
	CanarySinkholed bool
	// CanaryResolvedLive indicates GenericCanaryDNSBlockDomain resolved to a real non-unspecified IP.
	CanaryResolvedLive bool
	// ExtraAgentTargets allows callers to include fail-closed service names/processes.
	ExtraAgentTargets []string
	// Active TUN DNS handoff posture (optional; populated when an egress TUN
	// session is live so doctor can detect macOS DNS handoff drift or a wedged
	// mDNSResponder UDP querier socket after a Network Extension toggle).
	DNSHandoffActive     bool
	DNSHandoffService    string
	DNSHandoffExpected   []string
	DNSHandoffActual     []string
	DNSHandoffActualAuto bool
	CriticalHostProbes   map[string][]netip.Addr
}

var protectedTunnelTokens = []string{
	"sing-box",
	"wave-tun",
	"wave-tun-configurator",
	"tun-wave",
	"tun-wave-configurator",
	"vless-tun",
	"openconnect",
	"awg-proxy",
	"amnezia-awg",
	"vpn-core",
	"works.relux.vpn-core",
	"vpn-auth",
	"xray",
}

var protectedAgentTokens = []string{
	"codex",
	"claude",
	"claude-code",
	"com.anthropic.claude-code",
	"claudefordesktop",
	"com.anthropic.claudefordesktop",
	"agy",
	"antigravity",
	"com.google.antigravity",
	"language_server",
	"language_server_macos_arm",
}

// ParseSystemExtensionsList parses `systemextensionsctl list` output into
// structured NetworkExtensionInfo records.
func ParseSystemExtensionsList(output string) []NetworkExtensionInfo {
	var out []NetworkExtensionInfo
	inNetExt := false
	seenSectionHeader := false
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "--- ") {
			seenSectionHeader = true
			inNetExt = strings.Contains(strings.ToLower(trimmed), "network_extension")
			continue
		}
		if seenSectionHeader && !inNetExt {
			continue
		}
		if strings.HasPrefix(trimmed, "enabled") && strings.Contains(trimmed, "bundleID") {
			continue
		}
		if strings.HasSuffix(trimmed, "extension(s)") {
			continue
		}
		// macOS systemextensionsctl list emits tab-separated columns:
		// enabled \t active \t teamID \t bundleID (version) \t name \t [state]
		fields := strings.Split(line, "\t")
		if len(fields) < 4 {
			continue
		}
		enabled := strings.TrimSpace(fields[0]) == "*"
		active := strings.TrimSpace(fields[1]) == "*"
		teamID := clean(strings.TrimSpace(fields[2]), 32)
		bundleCol := strings.TrimSpace(fields[3])
		bundleID := bundleCol
		version := ""
		if idx := strings.Index(bundleCol, " ("); idx > 0 {
			bundleID = strings.TrimSpace(bundleCol[:idx])
			version = strings.TrimSuffix(strings.TrimSpace(bundleCol[idx+2:]), ")")
		}
		bundleID = clean(bundleID, 160)
		if bundleID == "" || !strings.Contains(bundleID, ".") {
			continue
		}
		name := ""
		state := ""
		if len(fields) >= 5 {
			name = clean(strings.TrimSpace(fields[4]), 160)
		}
		if len(fields) >= 6 {
			state = clean(strings.Trim(strings.TrimSpace(fields[5]), "[]"), 120)
		}
		if strings.Contains(strings.ToLower(state), "activated enabled") {
			enabled = true
			active = true
		}
		out = append(out, NetworkExtensionInfo{
			BundleID: bundleID,
			TeamID:   teamID,
			Version:  clean(version, 64),
			Name:     name,
			Enabled:  enabled,
			Active:   active,
			State:    state,
			Kind:     classifyNetworkExtension(bundleID, name),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Active != out[j].Active {
			return out[i].Active
		}
		if out[i].Enabled != out[j].Enabled {
			return out[i].Enabled
		}
		if out[i].BundleID != out[j].BundleID {
			return out[i].BundleID < out[j].BundleID
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		if out[i].TeamID != out[j].TeamID {
			return out[i].TeamID < out[j].TeamID
		}
		if out[i].State != out[j].State {
			return out[i].State < out[j].State
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func classifyNetworkExtension(bundleID, name string) string {
	low := strings.ToLower(bundleID + " " + name)
	switch {
	case strings.Contains(low, "adguard") && !strings.Contains(low, "vpn"):
		return "adguard"
	case strings.Contains(low, "cisco.anyconnect") || strings.Contains(low, "anyconnect"):
		return "cisco"
	case strings.Contains(low, "tailscale"):
		return "tailscale"
	case strings.Contains(low, "netfilter") || strings.Contains(low, "socket") || strings.Contains(low, "filter"):
		return "netfilter"
	case strings.Contains(low, "vpn") || strings.Contains(low, "wireguard") || strings.Contains(low, "packettunnel"):
		return "vpn"
	default:
		return "other"
	}
}

// ParseScutilProxy extracts PAC activation status and a sanitized PAC URL
// (stripping userinfo, query string, and fragment) from `scutil --proxy`.
// Top-level settings take precedence over nested __SCOPED__ blocks so scoped
// interfaces with ProxyAutoConfigEnable=0 never clobber an active top-level PAC.
func ParseScutilProxy(output string) (pacEnabled bool, pacURL string) {
	type blockState struct {
		depth   int
		enabled bool
		url     string
	}
	var (
		depth        int
		topEnabled   bool
		topURL       string
		scopedEnable bool
		scopedURL    string
		stack        = []blockState{{depth: 0}}
	)
	recordBlock := func(b blockState) {
		if !b.enabled {
			return
		}
		if b.depth <= 1 {
			topEnabled = true
			if b.url != "" {
				topURL = b.url
			}
		} else if !scopedEnable {
			scopedEnable = true
			scopedURL = b.url
		}
	}
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasSuffix(line, "{") {
			depth++
			stack = append(stack, blockState{depth: depth})
			continue
		}
		if line == "}" || strings.HasPrefix(line, "}") {
			if len(stack) > 1 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				recordBlock(top)
			}
			if depth > 0 {
				depth--
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		cur := &stack[len(stack)-1]
		switch key {
		case "ProxyAutoConfigEnable":
			cur.enabled = val == "1" || strings.EqualFold(val, "true")
		case "ProxyAutoConfigURLString":
			cur.url = sanitizeProxyURL(val)
		}
	}
	for i := len(stack) - 1; i >= 0; i-- {
		recordBlock(stack[i])
	}
	if topEnabled {
		return true, topURL
	}
	if scopedEnable {
		return true, scopedURL
	}
	return false, ""
}

func sanitizeProxyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(redacted)"
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return "(redacted)"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return clean(u.String(), 200)
}

// ParseAdGuardPreferencesJSON decodes strictly allowlisted non-secret fields
// from AdGuard for Mac's preferences JSON. License keys, auth tokens,
// certificates, and user identifiers are never deserialized.
func ParseAdGuardPreferencesJSON(raw []byte) (AdGuardPrefsSnapshot, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return AdGuardPrefsSnapshot{}, fmt.Errorf("empty adguard preferences json")
	}
	type rawFilteredApp struct {
		Enabled      *bool    `json:"enabled"`
		IsEnabled    *bool    `json:"isEnabled"`
		BundleID     string   `json:"bundleId"`
		ProcessNames []string `json:"filteringProcessNames"`
		BundleIDs    []string `json:"filteringBundleIds"`
	}
	var wire struct {
		FilteringEnabled        bool             `json:"FilteringEnabled"`
		NetworkServiceType      int              `json:"NetworkServiceType"`
		StealthEnabled          bool             `json:"StealthEnabled"`
		StealthStripURL         bool             `json:"StealthStripUrl"`
		DNSProxyEnabled         *bool            `json:"DnsProxyEnabled"`
		DNSFilteringEnabled     *bool            `json:"DnsFilteringEnabled"`
		DNSProxyActiveProtocols map[string]int   `json:"DnsProxyActiveProtocols"`
		FilteringProcesses      []rawFilteredApp `json:"FilteringProcesses"`
		FilteringProcessesV2    []rawFilteredApp `json:"FilteringProcessesV2"`
		FilteringProcessesV2Old []rawFilteredApp `json:"FilteringProcessesV2Old"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return AdGuardPrefsSnapshot{}, fmt.Errorf("decode adguard preferences: %w", err)
	}
	dnsEnabled := wire.DNSProxyEnabled
	if dnsEnabled == nil {
		dnsEnabled = wire.DNSFilteringEnabled
	}
	snap := AdGuardPrefsSnapshot{
		Present:                 true,
		FilteringEnabled:        wire.FilteringEnabled,
		NetworkServiceType:      wire.NetworkServiceType,
		StealthEnabled:          wire.StealthEnabled,
		StealthStripURL:         wire.StealthStripURL,
		DNSFilteringEnabled:     dnsEnabled,
		DNSProxyActiveProtocols: wire.DNSProxyActiveProtocols,
	}
	rawApps := wire.FilteringProcessesV2
	if len(rawApps) == 0 {
		rawApps = wire.FilteringProcesses
	}
	if len(rawApps) == 0 {
		rawApps = wire.FilteringProcessesV2Old
	}
	for _, item := range rawApps {
		enabled := true
		if item.Enabled != nil {
			enabled = *item.Enabled
		} else if item.IsEnabled != nil {
			enabled = *item.IsEnabled
		}
		var names, bids []string
		for _, n := range item.ProcessNames {
			if c := clean(n, 120); c != "" {
				names = append(names, c)
			}
		}
		if c := clean(item.BundleID, 160); c != "" {
			bids = append(bids, c)
		}
		for _, b := range item.BundleIDs {
			if c := clean(b, 160); c != "" {
				bids = append(bids, c)
			}
		}
		if len(names) == 0 && len(bids) == 0 {
			continue
		}
		snap.FilteredApps = append(snap.FilteredApps, AdGuardFilteredApp{
			Enabled:      enabled,
			ProcessNames: names,
			BundleIDs:    bids,
		})
	}
	return snap, nil
}

// ParseAdGuardPreferencesXML decodes strictly allowlisted non-secret fields
// from an Apple XML property list (`plutil -convert xml1 -o -`). Any non-
// allowlisted key (including <data>, <date>, credentials, license keys, or
// certificates) is skipped immediately via xml.Decoder.Skip without decoding.
func ParseAdGuardPreferencesXML(raw []byte) (AdGuardPrefsSnapshot, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return AdGuardPrefsSnapshot{}, fmt.Errorf("empty adguard preferences xml")
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	rootDictFound := false
	seenPlist := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return AdGuardPrefsSnapshot{}, fmt.Errorf("missing root dict in adguard preferences xml")
			}
			return AdGuardPrefsSnapshot{}, fmt.Errorf("parse adguard preferences xml: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if !seenPlist && se.Name.Local == "plist" {
			seenPlist = true
			continue
		}
		if se.Name.Local == "dict" {
			rootDictFound = true
			break
		}
		return AdGuardPrefsSnapshot{}, fmt.Errorf("unexpected root element <%s> in adguard preferences xml", clean(se.Name.Local, 32))
	}
	if !rootDictFound {
		return AdGuardPrefsSnapshot{}, fmt.Errorf("missing root dict in adguard preferences xml")
	}
	snap := AdGuardPrefsSnapshot{Present: true}
	var dnsProxyEnabled, dnsFilteringEnabled *bool
	var appsV1, appsV2, appsV2Old []AdGuardFilteredApp
	for {
		keyStart, ok, err := nextPlistChildStart(dec)
		if err != nil {
			return AdGuardPrefsSnapshot{}, fmt.Errorf("parse adguard preferences xml: %w", err)
		}
		if !ok {
			break
		}
		if keyStart.Name.Local != "key" {
			if err := dec.Skip(); err != nil {
				return AdGuardPrefsSnapshot{}, fmt.Errorf("skip unexpected plist element: %w", err)
			}
			continue
		}
		var keyName string
		if err := dec.DecodeElement(&keyName, &keyStart); err != nil {
			return AdGuardPrefsSnapshot{}, fmt.Errorf("decode plist key: %w", err)
		}
		valStart, ok, err := nextPlistChildStart(dec)
		if err != nil {
			return AdGuardPrefsSnapshot{}, fmt.Errorf("parse plist value for %s: %w", clean(keyName, 64), err)
		}
		if !ok {
			return AdGuardPrefsSnapshot{}, fmt.Errorf("missing plist value for key %s", clean(keyName, 64))
		}
		switch keyName {
		case "FilteringEnabled":
			v, valid, err := readPlistBool(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			if valid {
				snap.FilteringEnabled = v
			}
		case "NetworkServiceType":
			v, valid, err := readPlistInt(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			if valid {
				snap.NetworkServiceType = v
			}
		case "StealthEnabled":
			v, valid, err := readPlistBool(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			if valid {
				snap.StealthEnabled = v
			}
		case "StealthStripUrl":
			v, valid, err := readPlistBool(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			if valid {
				snap.StealthStripURL = v
			}
		case "DnsProxyEnabled":
			v, valid, err := readPlistBool(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			if valid {
				dnsProxyEnabled = &v
			}
		case "DnsFilteringEnabled":
			v, valid, err := readPlistBool(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			if valid {
				dnsFilteringEnabled = &v
			}
		case "DnsProxyActiveProtocols":
			m, err := readPlistStringIntMap(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			snap.DNSProxyActiveProtocols = m
		case "FilteringProcesses":
			apps, err := readPlistFilteredApps(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			appsV1 = apps
		case "FilteringProcessesV2":
			apps, err := readPlistFilteredApps(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			appsV2 = apps
		case "FilteringProcessesV2Old":
			apps, err := readPlistFilteredApps(dec, valStart)
			if err != nil {
				return AdGuardPrefsSnapshot{}, err
			}
			appsV2Old = apps
		default:
			if err := dec.Skip(); err != nil {
				return AdGuardPrefsSnapshot{}, fmt.Errorf("skip plist value: %w", err)
			}
		}
	}
	if dnsProxyEnabled != nil {
		snap.DNSFilteringEnabled = dnsProxyEnabled
	} else {
		snap.DNSFilteringEnabled = dnsFilteringEnabled
	}
	switch {
	case len(appsV2) > 0:
		snap.FilteredApps = appsV2
	case len(appsV1) > 0:
		snap.FilteredApps = appsV1
	default:
		snap.FilteredApps = appsV2Old
	}
	return snap, nil
}

func nextPlistChildStart(dec *xml.Decoder) (xml.StartElement, bool, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return xml.StartElement{}, false, io.ErrUnexpectedEOF
			}
			return xml.StartElement{}, false, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, true, nil
		case xml.EndElement:
			return xml.StartElement{}, false, nil
		}
	}
}

func readPlistBool(dec *xml.Decoder, start xml.StartElement) (bool, bool, error) {
	switch start.Name.Local {
	case "true":
		return true, true, dec.Skip()
	case "false":
		return false, true, dec.Skip()
	case "integer":
		v, ok, err := readPlistInt(dec, start)
		return v != 0, ok, err
	default:
		return false, false, dec.Skip()
	}
}

func readPlistInt(dec *xml.Decoder, start xml.StartElement) (int, bool, error) {
	if start.Name.Local != "integer" {
		return 0, false, dec.Skip()
	}
	var s string
	if err := dec.DecodeElement(&s, &start); err != nil {
		return 0, false, err
	}
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, false, nil
	}
	return v, true, nil
}

func readPlistString(dec *xml.Decoder, start xml.StartElement) (string, error) {
	if start.Name.Local != "string" {
		return "", dec.Skip()
	}
	var s string
	if err := dec.DecodeElement(&s, &start); err != nil {
		return "", err
	}
	return s, nil
}

func readPlistStringArray(dec *xml.Decoder, start xml.StartElement, maxLen int) ([]string, error) {
	if start.Name.Local != "array" {
		return nil, dec.Skip()
	}
	var out []string
	for {
		child, ok, err := nextPlistChildStart(dec)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		s, err := readPlistString(dec, child)
		if err != nil {
			return nil, err
		}
		if c := clean(s, maxLen); c != "" {
			out = append(out, c)
		}
	}
	return out, nil
}

func readPlistStringIntMap(dec *xml.Decoder, start xml.StartElement) (map[string]int, error) {
	if start.Name.Local != "dict" {
		return nil, dec.Skip()
	}
	out := map[string]int{}
	for {
		keyStart, ok, err := nextPlistChildStart(dec)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		if keyStart.Name.Local != "key" {
			if err := dec.Skip(); err != nil {
				return nil, err
			}
			continue
		}
		var k string
		if err := dec.DecodeElement(&k, &keyStart); err != nil {
			return nil, err
		}
		valStart, ok, err := nextPlistChildStart(dec)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, io.ErrUnexpectedEOF
		}
		if valStart.Name.Local == "integer" {
			v, valid, err := readPlistInt(dec, valStart)
			if err != nil {
				return nil, err
			}
			if valid {
				if ck := clean(k, 64); ck != "" {
					out[ck] = v
				}
			}
		} else if err := dec.Skip(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func readPlistFilteredApps(dec *xml.Decoder, start xml.StartElement) ([]AdGuardFilteredApp, error) {
	if start.Name.Local != "array" {
		return nil, dec.Skip()
	}
	var out []AdGuardFilteredApp
	for {
		child, ok, err := nextPlistChildStart(dec)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		if child.Name.Local != "dict" {
			if err := dec.Skip(); err != nil {
				return nil, err
			}
			continue
		}
		var (
			enabledVal   *bool
			isEnabledVal *bool
			bundleID     string
			names        []string
			bids         []string
		)
		for {
			kStart, ok, err := nextPlistChildStart(dec)
			if err != nil {
				return nil, err
			}
			if !ok {
				break
			}
			if kStart.Name.Local != "key" {
				if err := dec.Skip(); err != nil {
					return nil, err
				}
				continue
			}
			var k string
			if err := dec.DecodeElement(&k, &kStart); err != nil {
				return nil, err
			}
			vStart, ok, err := nextPlistChildStart(dec)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, io.ErrUnexpectedEOF
			}
			switch k {
			case "enabled":
				v, valid, err := readPlistBool(dec, vStart)
				if err != nil {
					return nil, err
				}
				if valid {
					enabledVal = &v
				}
			case "isEnabled":
				v, valid, err := readPlistBool(dec, vStart)
				if err != nil {
					return nil, err
				}
				if valid {
					isEnabledVal = &v
				}
			case "bundleId":
				s, err := readPlistString(dec, vStart)
				if err != nil {
					return nil, err
				}
				bundleID = clean(s, 160)
			case "filteringProcessNames":
				arr, err := readPlistStringArray(dec, vStart, 120)
				if err != nil {
					return nil, err
				}
				names = append(names, arr...)
			case "filteringBundleIds":
				arr, err := readPlistStringArray(dec, vStart, 160)
				if err != nil {
					return nil, err
				}
				bids = append(bids, arr...)
			default:
				if err := dec.Skip(); err != nil {
					return nil, err
				}
			}
		}
		if bundleID != "" {
			bids = append([]string{bundleID}, bids...)
		}
		if len(names) == 0 && len(bids) == 0 {
			continue
		}
		enabled := true
		if enabledVal != nil {
			enabled = *enabledVal
		} else if isEnabledVal != nil {
			enabled = *isEnabledVal
		}
		out = append(out, AdGuardFilteredApp{
			Enabled:      enabled,
			ProcessNames: names,
			BundleIDs:    bids,
		})
	}
	return out, nil
}

// DetectFilteredProtectedApps checks AdGuard's enabled filtered-app entries
// against WaveTun tunnel binaries and protected AI/agent binaries using exact
// token matching (avoiding substring false positives).
func DetectFilteredProtectedApps(apps []AdGuardFilteredApp, extraAgentTargets []string) (tunnelHits []string, agentHits []string) {
	tunnelSet := make(map[string]struct{}, len(protectedTunnelTokens))
	for _, tok := range protectedTunnelTokens {
		tunnelSet[strings.ToLower(tok)] = struct{}{}
	}
	agentSet := make(map[string]struct{}, len(protectedAgentTokens)+len(extraAgentTargets))
	for _, tok := range protectedAgentTokens {
		agentSet[strings.ToLower(tok)] = struct{}{}
	}
	for _, tok := range extraAgentTargets {
		if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
			agentSet[t] = struct{}{}
		}
	}

	seenTunnel := map[string]bool{}
	seenAgent := map[string]bool{}
	for _, app := range apps {
		if !app.Enabled {
			continue
		}
		candidates := make([]string, 0, len(app.ProcessNames)+len(app.BundleIDs))
		candidates = append(candidates, app.ProcessNames...)
		candidates = append(candidates, app.BundleIDs...)
		for _, raw := range candidates {
			cleaned := clean(raw, 120)
			if cleaned == "" {
				continue
			}
			norm := strings.ToLower(strings.TrimSpace(filepath.Base(cleaned)))
			full := strings.ToLower(strings.TrimSpace(cleaned))
			if norm == "" {
				continue
			}
			if _, ok := tunnelSet[norm]; ok {
				seenTunnel[cleaned] = true
				continue
			}
			if _, ok := tunnelSet[full]; ok {
				seenTunnel[cleaned] = true
				continue
			}
			if _, ok := agentSet[norm]; ok {
				seenAgent[cleaned] = true
				continue
			}
			if _, ok := agentSet[full]; ok {
				seenAgent[cleaned] = true
			}
		}
	}
	for k := range seenTunnel {
		tunnelHits = append(tunnelHits, k)
	}
	for k := range seenAgent {
		agentHits = append(agentHits, k)
	}
	sort.Strings(tunnelHits)
	sort.Strings(agentHits)
	return tunnelHits, agentHits
}

func adguardFiltersSafari(apps []AdGuardFilteredApp) bool {
	sawSafari := false
	for _, app := range apps {
		for _, bid := range app.BundleIDs {
			low := strings.ToLower(strings.TrimSpace(bid))
			if low == "com.apple.safari" || low == "com.apple.safaritechnologypreview" {
				sawSafari = true
				if app.Enabled {
					return true
				}
			}
		}
	}
	if sawSafari {
		return false
	}
	return true
}

// DetectSafariDoubleFiltering reports whether AdGuard for Safari processes are
// currently running and whether both AdGuard for Mac network filtering and
// AdGuard for Safari are active simultaneously.
func DetectSafariDoubleFiltering(adguardNEActive, filteringEnabled bool, psCommOutput string) (safariRunning bool, doubleFiltering bool) {
	for _, rawLine := range strings.Split(psCommOutput, "\n") {
		low := strings.ToLower(strings.TrimSpace(rawLine))
		if low == "" {
			continue
		}
		if strings.Contains(low, "adguard for safari") ||
			strings.Contains(low, "com.adguard.safari.adguard") ||
			strings.Contains(low, "adguardsafariapp") {
			safariRunning = true
			break
		}
	}
	return safariRunning, adguardNEActive && filteringEnabled && safariRunning
}

// IsSinkholedAddrs reports whether a DNS lookup succeeded and returned only
// unspecified addresses (0.0.0.0 or ::).
func IsSinkholedAddrs(addrs []netip.Addr) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !a.Unmap().IsUnspecified() {
			return false
		}
	}
	return true
}

// EvaluateCoexistence turns a collected CoexistenceSnapshot into a structured
// CoexistenceHealth report with deterministic findings and remediations.
func EvaluateCoexistence(snap CoexistenceSnapshot) CoexistenceHealth {
	h := CoexistenceHealth{Available: snap.Available}
	if !snap.Available {
		return h
	}
	if snap.SystemExtensionsError != "" {
		h.Error = clean(snap.SystemExtensionsError, 256)
	}
	exts := ParseSystemExtensionsList(snap.SystemExtensionsRaw)
	h.NetworkExtensions = exts

	adguardNEActive := false
	adguardInstalled := snap.AdGuardPrefs.Present
	for _, ext := range exts {
		if ext.Kind == "adguard" {
			adguardInstalled = true
			if ext.Active && ext.Enabled {
				adguardNEActive = true
			}
		}
	}
	safariRunning, doubleFiltering := DetectSafariDoubleFiltering(
		adguardNEActive,
		snap.AdGuardPrefs.FilteringEnabled && adguardFiltersSafari(snap.AdGuardPrefs.FilteredApps),
		snap.ProcessCommandsRaw,
	)
	if safariRunning {
		adguardInstalled = true
	}

	evaluateDNSHandoffAndCriticalHosts(&h, snap, adguardInstalled)

	if !adguardInstalled {
		return h
	}

	mode := "unknown"
	if snap.AdGuardPrefs.Present && snap.AdGuardPrefsError == "" {
		switch snap.AdGuardPrefs.NetworkServiceType {
		case 0:
			mode = "network_extension"
		case 1:
			mode = "automatic_proxy"
		default:
			mode = fmt.Sprintf("mode_%d", snap.AdGuardPrefs.NetworkServiceType)
		}
	}

	pacActive, pacURL := ParseScutilProxy(snap.ScutilProxyRaw)
	tunnelHits, agentHits := DetectFilteredProtectedApps(snap.AdGuardPrefs.FilteredApps, snap.ExtraAgentTargets)

	var sinkholed []string
	for domain, addrs := range snap.DNSProbeResults {
		if IsSinkholedAddrs(addrs) {
			sinkholed = append(sinkholed, clean(domain, 160))
		}
	}
	sort.Strings(sinkholed)

	var enabledDNSFilters []string
	for _, f := range snap.AdGuardDNSFilters {
		if c := clean(f, 120); c != "" {
			enabledDNSFilters = append(enabledDNSFilters, c)
		}
	}
	sort.Strings(enabledDNSFilters)

	// Determine whether AdGuard DNS Protection is actively intercepting port 53:
	// 1. Live sinkholed configured bypass/overlay domains -> definite YES.
	// 2. Explicit DnsProxyEnabled / DnsFilteringEnabled in preferences plist -> authoritative.
	// 3. Live canary sinkholed to 0.0.0.0 / :: -> YES.
	// 4. Live canary resolved to a real non-unspecified IP -> NO (zero false positives when DNS Protection is off while cached DB still has filters).
	// 5. Offline fallback (canary neither resolved live nor sinkholed): enabled DNS filters + active protocols under active AdGuard NE -> YES.
	dnsProtectionActive := false
	if adguardNEActive {
		if len(sinkholed) > 0 {
			dnsProtectionActive = true
		} else if snap.AdGuardPrefs.DNSFilteringEnabled != nil {
			dnsProtectionActive = *snap.AdGuardPrefs.DNSFilteringEnabled
		} else if snap.CanarySinkholed {
			dnsProtectionActive = true
		} else if snap.CanaryProbed && snap.CanaryResolvedLive {
			dnsProtectionActive = false
		} else if len(enabledDNSFilters) > 0 && len(snap.AdGuardPrefs.DNSProxyActiveProtocols) > 0 {
			dnsProtectionActive = true
		}
	}

	ag := &AdGuardCoexistence{
		Installed:              true,
		NetworkExtensionActive: adguardNEActive,
		FilteringEnabled:       snap.AdGuardPrefs.FilteringEnabled,
		NetworkServiceMode:     mode,
		StealthEnabled:         snap.AdGuardPrefs.StealthEnabled,
		StealthStripURL:        snap.AdGuardPrefs.StealthStripURL,
		DNSProtectionActive:    dnsProtectionActive,
		DNSEnabledFilters:      enabledDNSFilters,
		SinkholedDomains:       sinkholed,
		FilteredTunnelApps:     tunnelHits,
		FilteredAgentApps:      agentHits,
		SafariExtensionRunning: safariRunning,
		SafariDoubleFiltering:  doubleFiltering,
		PACActive:              pacActive,
		PACURL:                 pacURL,
		PACConflict:            adguardNEActive && pacActive,
		Error:                  clean(snap.AdGuardPrefsError, 256),
	}
	h.AdGuard = ag

	if len(tunnelHits) > 0 {
		sev := "fail"
		detail := fmt.Sprintf("AdGuard FilteringProcesses includes tunnel binary(s): %s", strings.Join(tunnelHits, ", "))
		activelyFiltering := snap.AdGuardPrefs.FilteringEnabled && (adguardNEActive || snap.AdGuardPrefs.NetworkServiceType != 0)
		if !activelyFiltering {
			sev = "warn"
			detail += " (AdGuard protection currently inactive)"
		}
		h.Findings = append(h.Findings, CoexistenceFinding{
			Code:        FindingAdGuardTunnelBinaryFiltered,
			Severity:    sev,
			Detail:      detail,
			Remediation: "Remove tunnel binaries from AdGuard Filtered Apps so TLS/tunnel traffic is never MITM-intercepted.",
		})
	}
	if len(agentHits) > 0 {
		h.Findings = append(h.Findings, CoexistenceFinding{
			Code:        FindingAdGuardAgentBinaryFiltered,
			Severity:    "warn",
			Detail:      fmt.Sprintf("AdGuard FilteringProcesses includes protected agent binary(s): %s", strings.Join(agentHits, ", ")),
			Remediation: "Exclude AI/CLI agent binaries from AdGuard Filtered Apps to protect long-lived TLS/SSE streams.",
		})
	}
	if dnsProtectionActive {
		parts := []string{"AdGuard DNS Protection intercepts port-53 queries ahead of WaveTun split-horizon DNS"}
		if len(enabledDNSFilters) > 0 {
			parts = append(parts, "filters="+strings.Join(enabledDNSFilters, ","))
		}
		if len(sinkholed) > 0 {
			parts = append(parts, "sinkholed="+strings.Join(sinkholed, ","))
		} else if snap.CanarySinkholed {
			parts = append(parts, "canary_sinkholed="+GenericCanaryDNSBlockDomain)
		}
		h.Findings = append(h.Findings, CoexistenceFinding{
			Code:        FindingAdGuardDNSProxyConflict,
			Severity:    "warn",
			Detail:      strings.Join(parts, "; "),
			Remediation: "Disable AdGuard DNS Protection so WaveTun sing-box hijack-dns and /etc/resolver/* remain the single DNS authority (browser HTTPS ad-blocking stays intact).",
		})
	}
	if doubleFiltering {
		h.Findings = append(h.Findings, CoexistenceFinding{
			Code:        FindingAdGuardSafariDoubleFilter,
			Severity:    "warn",
			Detail:      "Both AdGuard for Mac network filtering and AdGuard for Safari extension are active simultaneously",
			Remediation: "Disable redundant AdGuard for Safari content blockers when AdGuard for Mac HTTPS filtering is active.",
		})
	}
	if ag.PACConflict {
		detail := "macOS Proxy Auto-Config (PAC) is active alongside AdGuard Network Extension"
		if pacURL != "" {
			detail += " (" + pacURL + ")"
		}
		h.Findings = append(h.Findings, CoexistenceFinding{
			Code:        FindingAdGuardPACConflict,
			Severity:    "warn",
			Detail:      detail,
			Remediation: "Set AdGuard upstream proxy to 'No proxy' if AdGuard logs PAC fetch failures for overlay-only PAC URLs.",
		})
	}
	return h
}

// FormatCoexistenceText renders CoexistenceHealth into sanitized human-readable
// doctor output lines.
func FormatCoexistenceText(c *CoexistenceHealth) string {
	if c == nil || !c.Available {
		return ""
	}
	var b strings.Builder
	activeExts := make([]string, 0, len(c.NetworkExtensions))
	for _, ext := range c.NetworkExtensions {
		if ext.Active && ext.Enabled {
			label := ext.BundleID
			if ext.Kind != "" && ext.Kind != "other" {
				label += "(" + ext.Kind + ")"
			}
			activeExts = append(activeExts, label)
		}
	}
	if len(activeExts) > 0 {
		fmt.Fprintf(&b, "Network Extensions: active=%d [%s]\n", len(activeExts), clean(strings.Join(activeExts, ", "), 512))
	} else if c.Error != "" {
		fmt.Fprintf(&b, "Network Extensions: error=%s\n", clean(c.Error, 256))
	} else {
		fmt.Fprintln(&b, "Network Extensions: active=0")
	}
	if ag := c.AdGuard; ag != nil && ag.Installed {
		fmt.Fprintf(&b, "Coexistence AdGuard: ne_active=%t mode=%s filtering=%t stealth=%t strip_url=%t dns_protection=%t safari_double=%t pac_conflict=%t\n",
			ag.NetworkExtensionActive, clean(ag.NetworkServiceMode, 32), ag.FilteringEnabled, ag.StealthEnabled, ag.StealthStripURL, ag.DNSProtectionActive, ag.SafariDoubleFiltering, ag.PACConflict)
		if len(ag.DNSEnabledFilters) > 0 || len(ag.SinkholedDomains) > 0 {
			fmt.Fprintf(&b, "  adguard dns: filters=[%s] sinkholed=[%s]\n",
				clean(strings.Join(ag.DNSEnabledFilters, ", "), 256),
				clean(strings.Join(ag.SinkholedDomains, ", "), 256))
		}
		if len(ag.FilteredTunnelApps) > 0 || len(ag.FilteredAgentApps) > 0 {
			fmt.Fprintf(&b, "  adguard filtered protected apps: tunnel=[%s] agent=[%s]\n",
				clean(strings.Join(ag.FilteredTunnelApps, ", "), 256),
				clean(strings.Join(ag.FilteredAgentApps, ", "), 256))
		}
		if ag.Error != "" {
			fmt.Fprintf(&b, "  adguard prefs error: %s\n", clean(ag.Error, 256))
		}
	}
	if c.DNSHandoffDrifted || len(c.UnresolvedCriticalHosts) > 0 {
		fmt.Fprintf(&b, "Coexistence DNS: handoff_drifted=%t service=%s expected=[%s] actual=[%s] unresolved_critical=[%s]\n",
			c.DNSHandoffDrifted,
			clean(c.DNSHandoffService, 64),
			clean(strings.Join(c.DNSHandoffExpected, ","), 128),
			clean(strings.Join(c.DNSHandoffActual, ","), 128),
			clean(strings.Join(c.UnresolvedCriticalHosts, ", "), 256))
	}
	for _, f := range c.Findings {
		fmt.Fprintf(&b, "  coexistence [%s] %s: %s\n", clean(f.Severity, 8), clean(f.Code, 64), clean(f.Detail, 320))
		if f.Remediation != "" {
			fmt.Fprintf(&b, "    remediation: %s\n", clean(f.Remediation, 320))
		}
	}
	return b.String()
}

func normalizeCoexistenceIPv4(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		u := addr.Unmap()
		if !u.Is4() {
			continue
		}
		s := u.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func evaluateDNSHandoffAndCriticalHosts(h *CoexistenceHealth, snap CoexistenceSnapshot, adguardInstalled bool) {
	if snap.DNSHandoffActive && len(snap.DNSHandoffExpected) > 0 {
		expected := normalizeCoexistenceIPv4(snap.DNSHandoffExpected)
		actual := normalizeCoexistenceIPv4(snap.DNSHandoffActual)
		h.DNSHandoffService = clean(snap.DNSHandoffService, 64)
		h.DNSHandoffExpected = expected
		if snap.DNSHandoffActualAuto {
			h.DNSHandoffActual = []string{"automatic"}
		} else if len(actual) > 0 {
			h.DNSHandoffActual = actual
		}
		if len(expected) > 0 && (snap.DNSHandoffActualAuto || (len(actual) > 0 && !slices.Equal(actual, expected))) {
			h.DNSHandoffDrifted = true
			actualLabel := "automatic"
			if !snap.DNSHandoffActualAuto {
				actualLabel = strings.Join(actual, ",")
			}
			serviceLabel := h.DNSHandoffService
			if serviceLabel == "" {
				serviceLabel = "system"
			}
			h.Findings = append(h.Findings, CoexistenceFinding{
				Code:        FindingDNSHandoffDrift,
				Severity:    "fail",
				Detail:      fmt.Sprintf("Active TUN DNS handoff on %s drifted (expected [%s], actual [%s])", serviceLabel, strings.Join(expected, ","), actualLabel),
				Remediation: "Re-apply DNS handoff via 'wave-tun up <egress>' or enable per-tunnel auto_reconnect so WaveTun watchdog self-heals macOS DNS drift automatically.",
			})
		}
	}

	if len(snap.CriticalHostProbes) == 0 {
		return
	}
	var unresolved []string
	resolved := 0
	for host, addrs := range snap.CriticalHostProbes {
		cHost := clean(host, 160)
		if cHost == "" {
			continue
		}
		if len(addrs) == 0 {
			unresolved = append(unresolved, cHost)
		} else {
			resolved++
		}
	}
	if len(unresolved) == 0 {
		return
	}
	sort.Strings(unresolved)
	h.UnresolvedCriticalHosts = unresolved

	var detail string
	if resolved > 0 {
		detail = fmt.Sprintf("System DNS failed for critical host(s) [%s] while other critical hosts resolved; this matches a wedged mDNSResponder UDP querier socket (EAGAIN) after a Network Extension restart", strings.Join(unresolved, ", "))
		if adguardInstalled {
			detail += " (e.g. toggling AdGuard DNS Protection / protection)"
		}
	} else {
		detail = fmt.Sprintf("System DNS failed for all probed critical host(s) [%s] on active TUN session", strings.Join(unresolved, ", "))
	}
	h.Findings = append(h.Findings, CoexistenceFinding{
		Code:        FindingDNSResolverWedged,
		Severity:    "fail",
		Detail:      detail,
		Remediation: "Flush/cycle macOS DNS (dscacheutil -flushcache && sudo killall -HUP mDNSResponder, or bounce Wi-Fi DNS handoff) or enable per-tunnel auto_reconnect so WaveTun watchdog runs non-disruptive DNS self-heal automatically.",
	})
}

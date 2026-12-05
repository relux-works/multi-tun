package awg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

var (
	handshakePollInterval  = 3 * time.Second
	handshakeTimeoutWindow = 15 * time.Second
	handshakeStaleAfter    = 180 * time.Second
	handshakeNow           = time.Now
)

// RunProxy creates only an in-process netstack; it never creates an OS TUN.
func RunProxy(ctx context.Context, cfg RuntimeConfig, logOut io.Writer) error {
	if err := ValidateRuntimeConfig(cfg); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	local := make([]netip.Addr, 0, len(cfg.Addresses))
	for _, value := range cfg.Addresses {
		addr, _ := parseAddress(value)
		local = append(local, addr)
	}
	dns := make([]netip.Addr, 0, len(cfg.DNS))
	for _, value := range cfg.DNS {
		addr, _ := netip.ParseAddr(value)
		dns = append(dns, addr)
	}
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	host, port, _ := splitEndpoint(cfg.Endpoint)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		resolveCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", host)
		if err != nil || len(ips) == 0 {
			return errors.New("resolve AWG endpoint failed")
		}
		ip = ips[0]
		for _, candidate := range ips {
			if candidate.Unmap().Is4() {
				ip = candidate.Unmap()
				break
			}
		}
	}
	uapi, err := BuildUAPI(cfg, net.JoinHostPort(ip.String(), port))
	if err != nil {
		return err
	}
	tunDev, tnet, err := netstack.CreateNetTUN(local, dns, mtu)
	if err != nil {
		return errors.New("create AWG userspace netstack failed")
	}
	logger := device.NewLogger(device.LogLevelError, "awg-proxy: ")
	var logMu sync.Mutex
	if logOut == nil {
		logOut = io.Discard
	}
	logLine := func(line string) {
		logMu.Lock()
		defer logMu.Unlock()
		_, _ = fmt.Fprintln(logOut, line)
	}
	// Error level only, with upstream details suppressed because UAPI errors may contain key material.
	logger.Errorf = func(string, ...any) {
		logLine("awg-proxy device error")
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	// Device.Close owns and closes tunDev; netstack's Close is not idempotent.
	defer dev.Close()
	if err := dev.IpcSet(uapi); err != nil {
		return errors.New("configure AWG device failed")
	}
	if err := dev.Up(); err != nil {
		return errors.New("start AWG device failed")
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return errors.New("bind AWG loopback listener failed")
	}
	defer ln.Close()
	logLine(fmt.Sprintf("awg-proxy listening on %s endpoint=%s mtu=%d", ln.Addr(), cfg.Endpoint, mtu))

	monCtx, monCancel := context.WithCancel(ctx)
	var monWG sync.WaitGroup
	monWG.Add(1)
	go func() {
		defer monWG.Done()
		monitorHandshakes(monCtx, dev.IpcGet, hasEnabledKeepalive(cfg.PersistentKeepalive), logLine)
	}()
	defer func() {
		monCancel()
		monWG.Wait()
	}()
	return ServeSOCKS5(ctx, ln, netstackAdapter{tnet}, logOut)
}

func hasEnabledKeepalive(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if a, b, ok := strings.Cut(s, "-"); ok {
		lo, errA := strconv.Atoi(strings.TrimSpace(a))
		hi, errB := strconv.Atoi(strings.TrimSpace(b))
		return errA == nil && errB == nil && (lo > 0 || hi > 0)
	}
	v, err := strconv.Atoi(s)
	return err == nil && v > 0
}

func parseHandshakeStats(ipc string) (lastHandshake int64, txBytes int64) {
	for _, line := range strings.Split(ipc, "\n") {
		switch {
		case strings.HasPrefix(line, "last_handshake_time_sec="):
			v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "last_handshake_time_sec=")), 10, 64)
			if err == nil && v > lastHandshake {
				lastHandshake = v
			}
		case strings.HasPrefix(line, "tx_bytes="):
			v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "tx_bytes=")), 10, 64)
			if err == nil && v > txBytes {
				txBytes = v
			}
		}
	}
	return lastHandshake, txBytes
}

// monitorHandshakes polls WireGuard UAPI strictly for last_handshake_time_sec
// and tx_bytes and emits fixed sanitized lines (never logging keys, endpoints,
// or raw UAPI).
func monitorHandshakes(ctx context.Context, ipcGet func() (string, error), hasKeepalive bool, logLine func(string)) {
	if ipcGet == nil || logLine == nil {
		return
	}
	interval := handshakePollInterval
	if interval <= 0 {
		interval = 3 * time.Second
	}
	startedAt := handshakeNow()
	hadHandshake := false
	degraded := false
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			raw, err := ipcGet()
			if err != nil {
				continue
			}
			now := handshakeNow()
			ts, txBytes := parseHandshakeStats(raw)
			if ts > 0 {
				if hasKeepalive && handshakeStaleAfter > 0 && now.Unix()-ts >= int64(handshakeStaleAfter.Seconds()) {
					if !degraded {
						logLine("awg-proxy handshake stale")
						degraded = true
					}
					continue
				}
				if !hadHandshake || degraded {
					logLine("awg-proxy handshake ok")
					hadHandshake = true
					degraded = false
				}
				continue
			}
			if !hadHandshake && !degraded && (hasKeepalive || txBytes > 0) && handshakeTimeoutWindow > 0 && now.Sub(startedAt) >= handshakeTimeoutWindow {
				logLine("awg-proxy handshake timeout")
				degraded = true
			}
		}
	}
}

type netstackAdapter struct{ *netstack.Net }

func (n netstackAdapter) DialContextTCPAddrPort(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	return n.Net.DialContextTCPAddrPort(ctx, addr)
}
func (n netstackAdapter) DialUDPAddrPort(local, remote netip.AddrPort) (net.Conn, error) {
	return n.Net.DialUDPAddrPort(local, remote)
}

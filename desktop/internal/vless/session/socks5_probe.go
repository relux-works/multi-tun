package session

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// ProbeSOCKS5TCP opens a loopback SOCKS5 (RFC 1928 no-auth) TCP CONNECT to
// targetAddr and validates an RFC 1928 reply (VER=5, REP=0, RSV=0). On
// synchronous sidecars such as amnezia-awg (which only reply REP=0 after the
// remote upstream TCP dial succeeds), this proves end-to-end proxy dataplane
// reachability; on asynchronous proxies it verifies loopback SOCKS5 readiness.
func ProbeSOCKS5TCP(ctx context.Context, proxyAddr, targetAddr string) error {
	var dialer net.Dialer
	return ProbeSOCKS5TCPWithDialer(ctx, dialer.DialContext, proxyAddr, targetAddr)
}

// ProbeSOCKS5TCPWithDialer performs ProbeSOCKS5TCP using a caller-supplied dialer.
func ProbeSOCKS5TCPWithDialer(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), proxyAddr, targetAddr string) error {
	proxyAddr = strings.TrimSpace(proxyAddr)
	targetAddr = strings.TrimSpace(targetAddr)
	if proxyAddr == "" || targetAddr == "" {
		return errors.New("proxy and target addresses are required")
	}
	if dial == nil {
		var dialer net.Dialer
		dial = dialer.DialContext
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil || host == "" {
		return fmt.Errorf("invalid target address %q", targetAddr)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid target port in %q", targetAddr)
	}

	conn, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return fmt.Errorf("dial socks5 %s: %w", proxyAddr, err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	// Method negotiation: VER=5, NMETHODS=1, METHOD=0 (no auth).
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if methodResp[0] != 5 || methodResp[1] != 0 {
		return fmt.Errorf("socks5 auth negotiation rejected (ver=%d method=%d)", methodResp[0], methodResp[1])
	}

	// CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT.
	req := make([]byte, 0, 4+len(host)+3)
	req = append(req, 5, 1, 0)
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			req = append(req, 1)
			req = append(req, ip.AsSlice()...)
		} else {
			req = append(req, 4)
			req = append(req, ip.AsSlice()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("target hostname too long: %q", host)
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(portNum))

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}

	var replyHdr [4]byte
	if _, err := io.ReadFull(conn, replyHdr[:]); err != nil {
		return fmt.Errorf("socks5 connect reply: %w", err)
	}
	if replyHdr[0] != 5 || replyHdr[2] != 0 {
		return fmt.Errorf("socks5 invalid reply header (ver=%d rsv=%d)", replyHdr[0], replyHdr[2])
	}
	if replyHdr[1] != 0 {
		return fmt.Errorf("socks5 connect %s refused (code=%d)", targetAddr, replyHdr[1])
	}

	// Drain BND.ADDR + BND.PORT cleanly.
	var drain int
	switch replyHdr[3] {
	case 1:
		drain = 4 + 2
	case 4:
		drain = 16 + 2
	case 3:
		var nameLen [1]byte
		if _, err := io.ReadFull(conn, nameLen[:]); err != nil {
			return fmt.Errorf("socks5 reply domain length: %w", err)
		}
		drain = int(nameLen[0]) + 2
	default:
		return fmt.Errorf("socks5 unsupported reply atyp %d", replyHdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(drain)); err != nil {
		return fmt.Errorf("socks5 reply drain: %w", err)
	}
	return nil
}

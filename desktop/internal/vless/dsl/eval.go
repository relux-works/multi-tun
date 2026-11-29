package dsl

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// EvalContext supplies host, resolved IPs, and active tunnel identifiers to Eval.
type EvalContext struct {
	Host          string       `json:"host,omitempty"`
	IPs           []netip.Addr `json:"ips,omitempty"`
	ActiveTunnels []string     `json:"active_tunnels,omitempty"`
}

// ExplainTrace records the exact hierarchical evaluation decision for every AST node.
type ExplainTrace struct {
	Op       string         `json:"op"`
	Matched  bool           `json:"matched"`
	Reason   string         `json:"reason,omitempty"`
	RefID    string         `json:"ref_id,omitempty"`
	Values   []string       `json:"values,omitempty"`
	Children []ExplainTrace `json:"children,omitempty"`
}

// Eval evaluates Expr in-process against ctx and returns the boolean verdict and
// a structured ExplainTrace. Unresolved ref(...) nodes fail closed (false).
func (e *Expr) Eval(ctx EvalContext) (bool, ExplainTrace) {
	if e == nil {
		return false, ExplainTrace{Op: "nil", Matched: false, Reason: "nil expression"}
	}
	host := NormalizeHost(ctx.Host)
	ips := make([]netip.Addr, 0, len(ctx.IPs)+1)
	for _, ip := range ctx.IPs {
		if ip.IsValid() {
			ips = append(ips, ip.Unmap())
		}
	}
	hostIsIP := false
	if host != "" {
		if addr, err := netip.ParseAddr(host); err == nil {
			hostIsIP = true
			ips = append(ips, addr.Unmap())
		}
	}
	return e.evalNormalized(host, hostIsIP, ips, ctx.ActiveTunnels)
}

func (e *Expr) evalNormalized(host string, hostIsIP bool, ips []netip.Addr, activeTunnels []string) (bool, ExplainTrace) {
	trace := ExplainTrace{
		Op:    string(e.Op),
		RefID: e.ResolvedRefID,
	}
	switch e.Op {
	case OpAll:
		allMatched := len(e.Args) > 0
		trace.Children = make([]ExplainTrace, len(e.Args))
		for i, child := range e.Args {
			ok, childTrace := child.evalNormalized(host, hostIsIP, ips, activeTunnels)
			trace.Children[i] = childTrace
			if !ok {
				allMatched = false
			}
		}
		trace.Matched = allMatched
		if allMatched {
			trace.Reason = "all children matched"
		} else {
			trace.Reason = "one or more children did not match"
		}
		return allMatched, trace

	case OpAny:
		anyMatched := false
		trace.Children = make([]ExplainTrace, len(e.Args))
		for i, child := range e.Args {
			ok, childTrace := child.evalNormalized(host, hostIsIP, ips, activeTunnels)
			trace.Children[i] = childTrace
			if ok {
				anyMatched = true
			}
		}
		trace.Matched = anyMatched
		if anyMatched {
			trace.Reason = "at least one child matched"
		} else {
			trace.Reason = "no children matched"
		}
		return anyMatched, trace

	case OpNot:
		if len(e.Args) != 1 {
			trace.Matched = false
			trace.Reason = "invalid not arity"
			return false, trace
		}
		ok, childTrace := e.Args[0].evalNormalized(host, hostIsIP, ips, activeTunnels)
		trace.Children = []ExplainTrace{childTrace}
		trace.Matched = !ok
		if trace.Matched {
			trace.Reason = "negated child did not match"
		} else {
			trace.Reason = "negated child matched"
		}
		return trace.Matched, trace

	case OpHasSuffix:
		trace.Values = append([]string(nil), e.Values...)
		if host == "" || hostIsIP {
			trace.Reason = domainSkipReason(host, hostIsIP)
			return false, trace
		}
		for _, suffix := range e.Values {
			if matchDomainSuffix(host, suffix) {
				trace.Matched = true
				trace.Reason = fmt.Sprintf("host %q matched suffix %q", host, suffix)
				return true, trace
			}
		}
		trace.Reason = fmt.Sprintf("host %q matched no suffix", host)
		return false, trace

	case OpHasPrefix:
		trace.Values = append([]string(nil), e.Values...)
		if host == "" || hostIsIP {
			trace.Reason = domainSkipReason(host, hostIsIP)
			return false, trace
		}
		for _, prefix := range e.Values {
			if strings.HasPrefix(host, prefix) {
				trace.Matched = true
				trace.Reason = fmt.Sprintf("host %q matched prefix %q", host, prefix)
				return true, trace
			}
		}
		trace.Reason = fmt.Sprintf("host %q matched no prefix", host)
		return false, trace

	case OpLabelPrefix:
		trace.Values = append([]string(nil), e.Values...)
		if host == "" || hostIsIP {
			trace.Reason = domainSkipReason(host, hostIsIP)
			return false, trace
		}
		labels := strings.Split(host, ".")
		for _, label := range labels {
			for _, prefix := range e.Values {
				if strings.HasPrefix(label, prefix) {
					trace.Matched = true
					trace.Reason = fmt.Sprintf("label %q matched prefix %q", label, prefix)
					return true, trace
				}
			}
		}
		trace.Reason = fmt.Sprintf("no label in %q matched prefix", host)
		return false, trace

	case OpContains:
		trace.Values = append([]string(nil), e.Values...)
		if host == "" || hostIsIP {
			trace.Reason = domainSkipReason(host, hostIsIP)
			return false, trace
		}
		for _, kw := range e.Values {
			if strings.Contains(host, kw) {
				trace.Matched = true
				trace.Reason = fmt.Sprintf("host %q contains %q", host, kw)
				return true, trace
			}
		}
		trace.Reason = fmt.Sprintf("host %q contains none of keywords", host)
		return false, trace

	case OpEquals:
		trace.Values = append([]string(nil), e.Values...)
		if host == "" || hostIsIP {
			trace.Reason = domainSkipReason(host, hostIsIP)
			return false, trace
		}
		for _, exact := range e.Values {
			if host == exact {
				trace.Matched = true
				trace.Reason = fmt.Sprintf("host %q equals %q", host, exact)
				return true, trace
			}
		}
		trace.Reason = fmt.Sprintf("host %q matched no exact domain", host)
		return false, trace

	case OpMatches:
		trace.Values = append([]string(nil), e.Values...)
		if host == "" || hostIsIP {
			trace.Reason = domainSkipReason(host, hostIsIP)
			return false, trace
		}
		for i, pattern := range e.Values {
			var re *regexp.Regexp
			if i < len(e.regexps) {
				re = e.regexps[i]
			} else {
				var err error
				re, err = regexp.Compile(pattern)
				if err != nil {
					trace.Reason = fmt.Sprintf("invalid regex %q", pattern)
					return false, trace
				}
			}
			if re.MatchString(host) {
				trace.Matched = true
				trace.Reason = fmt.Sprintf("host %q matched regex %q", host, pattern)
				return true, trace
			}
		}
		trace.Reason = fmt.Sprintf("host %q matched no regex", host)
		return false, trace

	case OpInCIDR:
		trace.Values = append([]string(nil), e.Values...)
		if len(ips) == 0 {
			trace.Reason = "no IP addresses in evaluation context"
			return false, trace
		}
		for i, raw := range e.Values {
			var pfx netip.Prefix
			if i < len(e.prefixes) {
				pfx = e.prefixes[i]
			} else {
				var err error
				pfx, err = netip.ParsePrefix(raw)
				if err != nil {
					continue
				}
			}
			for _, ip := range ips {
				if pfx.Contains(ip) {
					trace.Matched = true
					trace.Reason = fmt.Sprintf("ip %s matched CIDR %s", ip.String(), pfx.String())
					return true, trace
				}
			}
		}
		trace.Reason = "no IP matched configured CIDRs"
		return false, trace

	case OpInTunnel:
		trace.Values = append([]string(nil), e.Values...)
		if len(activeTunnels) == 0 {
			trace.Reason = "no active tunnels in evaluation context"
			return false, trace
		}
		if MatchTunnelRule(e.Values, activeTunnels...) {
			trace.Matched = true
			trace.Reason = fmt.Sprintf("active tunnels %v matched %v", activeTunnels, e.Values)
			return true, trace
		}
		trace.Reason = fmt.Sprintf("active tunnels %v did not match %v", activeTunnels, e.Values)
		return false, trace

	case OpRef:
		trace.RefID = e.Ref
		trace.Matched = false
		trace.Reason = fmt.Sprintf("unresolved catalog ref %q (fail-closed)", e.Ref)
		return false, trace

	default:
		trace.Matched = false
		trace.Reason = fmt.Sprintf("unknown operator %q (fail-closed)", e.Op)
		return false, trace
	}
}

func domainSkipReason(host string, hostIsIP bool) string {
	if host == "" {
		return "empty host"
	}
	if hostIsIP {
		return fmt.Sprintf("host %q is an IP literal", host)
	}
	return "no host"
}

// matchDomainSuffix mirrors sing-box domain_suffix semantics:
// leading "." matches subdomains ending with that suffix (e.g. ".com" matches "a.com"),
// while bare suffix matches both apex and subdomains (e.g. "shopa.st" matches "shopa.st" and "m.shopa.st").
func matchDomainSuffix(host, suffix string) bool {
	if suffix == "" {
		return false
	}
	if strings.HasPrefix(suffix, ".") {
		return strings.HasSuffix(host, suffix)
	}
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

const (
	RoutingActionDirect = "direct"
	RoutingActionProxy  = "proxy"
	RoutingActionReject = "reject"
)

// CatalogEntry represents a named reusable predicate or tunnel group in
// config.json -> catalog. It accepts a concise DSL string, a native JSON AST
// object ({"op": ...}), or a structured object with when/tunnels and optional description.
type CatalogEntry struct {
	When        string   `json:"when,omitempty"`
	Description string   `json:"description,omitempty"`
	Tunnels     []string `json:"tunnels,omitempty"`
}

// UnmarshalJSON accepts a raw DSL string, a native JSON AST object, or a strict catalog object.
func (c *CatalogEntry) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return dsl.NewRefusal(dsl.RefusalInvalidDSL, "catalog entry cannot be null")
	}
	if trimmed[0] == '"' {
		var expr string
		if err := json.Unmarshal(trimmed, &expr); err != nil {
			return dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid catalog string: %v", err))
		}
		*c = CatalogEntry{When: expr}
		return nil
	}
	if trimmed[0] == '{' {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid catalog object: %v", err))
		}
		if _, isAST := probe["op"]; isAST {
			expr, err := dsl.ParseJSON(trimmed)
			if err != nil {
				return err
			}
			*c = CatalogEntry{When: expr.String()}
			return nil
		}
	}
	var obj struct {
		When        json.RawMessage `json:"when,omitempty"`
		Description string          `json:"description,omitempty"`
		Tunnels     []string        `json:"tunnels,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		return dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid catalog object: %v", err))
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return dsl.NewRefusal(dsl.RefusalInvalidDSL, "unexpected trailing token in catalog object")
	}
	whenStr, err := dsl.UnmarshalDSLString(obj.When)
	if err != nil {
		return err
	}
	*c = CatalogEntry{
		When:        whenStr,
		Description: obj.Description,
		Tunnels:     obj.Tunnels,
	}
	return nil
}

// MarshalJSON emits a concise string when only When is set, or an object otherwise.
func (c CatalogEntry) MarshalJSON() ([]byte, error) {
	if strings.TrimSpace(c.Description) == "" && len(c.Tunnels) == 0 {
		return json.Marshal(c.When)
	}
	type plain CatalogEntry
	return json.Marshal(plain(c))
}

// EffectiveWhen returns the DSL expression for this catalog entry, synthesizing
// inTunnel(...) when defined via Tunnels.
func (c CatalogEntry) EffectiveWhen() (string, error) {
	when := strings.TrimSpace(c.When)
	hasWhen := when != ""
	hasTunnels := len(c.Tunnels) > 0
	if hasWhen && hasTunnels {
		return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "catalog entry cannot specify both when and tunnels")
	}
	if !hasWhen && !hasTunnels {
		return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "catalog entry must specify when or tunnels")
	}
	if hasWhen {
		return when, nil
	}
	parts := make([]string, 0, len(c.Tunnels))
	for _, raw := range c.Tunnels {
		v := strings.TrimSpace(raw)
		if v == "" {
			return "", dsl.NewRefusal(dsl.RefusalInvalidDSL, "catalog tunnels entry cannot be empty")
		}
		parts = append(parts, strconv.Quote(v))
	}
	return fmt.Sprintf("inTunnel(%s)", strings.Join(parts, ", ")), nil
}

// RoutingRule is a composable DSL routing rule compiled into both in-process
// evaluation and native sing-box DNS/route rules.
type RoutingRule struct {
	ID          string `json:"id"`
	When        string `json:"when"`
	Action      string `json:"action"`
	Outbound    string `json:"outbound,omitempty"`
	DNSServer   string `json:"dns_server,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
	Description string `json:"description,omitempty"`
}

// UnmarshalJSON decodes RoutingRule strictly while accepting either a DSL string
// or a native JSON AST object for `when`.
func (r *RoutingRule) UnmarshalJSON(data []byte) error {
	var wire struct {
		ID          string          `json:"id"`
		When        json.RawMessage `json:"when"`
		Action      string          `json:"action"`
		Outbound    string          `json:"outbound,omitempty"`
		DNSServer   string          `json:"dns_server,omitempty"`
		Enabled     *bool           `json:"enabled,omitempty"`
		Description string          `json:"description,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid routing rule: %v", err))
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return dsl.NewRefusal(dsl.RefusalInvalidDSL, "unexpected trailing token in routing rule")
	}
	whenStr, err := dsl.UnmarshalDSLString(wire.When)
	if err != nil {
		return err
	}
	*r = RoutingRule{
		ID:          wire.ID,
		When:        whenStr,
		Action:      wire.Action,
		Outbound:    wire.Outbound,
		DNSServer:   wire.DNSServer,
		Enabled:     wire.Enabled,
		Description: wire.Description,
	}
	return nil
}

// IsEnabled reports whether the rule is active (nil defaults to true).
func (r RoutingRule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// NormalizedAction returns the lowercased trimmed action string.
func (r RoutingRule) NormalizedAction() string {
	return strings.ToLower(strings.TrimSpace(r.Action))
}

// EffectiveOutbound returns the sing-box route outbound tag for this rule.
func (r RoutingRule) EffectiveOutbound() string {
	if out := strings.TrimSpace(r.Outbound); out != "" {
		return out
	}
	switch r.NormalizedAction() {
	case RoutingActionDirect:
		return "direct"
	case RoutingActionProxy:
		return "proxy"
	default:
		return ""
	}
}

// EffectiveDNSServer returns the sing-box DNS server tag for this rule.
func (r RoutingRule) EffectiveDNSServer() string {
	if srv := strings.TrimSpace(r.DNSServer); srv != "" {
		return srv
	}
	switch r.NormalizedAction() {
	case RoutingActionDirect:
		return "dns-direct"
	case RoutingActionProxy:
		return "dns-proxy"
	default:
		return ""
	}
}

func cloneCatalog(in map[string]CatalogEntry) map[string]CatalogEntry {
	if in == nil {
		return nil
	}
	out := make(map[string]CatalogEntry, len(in))
	for k, v := range in {
		cp := v
		cp.Tunnels = cloneStrings(v.Tunnels)
		out[k] = cp
	}
	return out
}

func cloneRoutingRules(in []RoutingRule) []RoutingRule {
	if in == nil {
		return nil
	}
	out := make([]RoutingRule, len(in))
	for i, r := range in {
		cp := r
		if r.Enabled != nil {
			val := *r.Enabled
			cp.Enabled = &val
		}
		out[i] = cp
	}
	return out
}

func mergeRoutingRules(base []RoutingRule, override []RoutingRule) []RoutingRule {
	if override == nil {
		return cloneRoutingRules(base)
	}
	if len(override) == 0 {
		return []RoutingRule{}
	}
	result := cloneRoutingRules(base)
	for _, ov := range override {
		cp := ov
		if ov.Enabled != nil {
			val := *ov.Enabled
			cp.Enabled = &val
		}
		replaced := false
		for i := range result {
			if result[i].ID == cp.ID {
				result[i] = cp
				replaced = true
				break
			}
		}
		if !replaced {
			result = append(result, cp)
		}
	}
	return result
}

// RoutingRules returns the effective merged routing.rules slice.
func (c ProjectConfig) RoutingRules() []RoutingRule {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.RoutingRules()
	}
	return cloneRoutingRules(c.Routing.Rules)
}

// KnownTunnels returns the sorted, deduplicated list of configured tunnel
// identifiers (<server>, <server>/<profile>, and server-prefixed profile selectors).
func (c ProjectConfig) KnownTunnels() []string {
	if len(c.Servers) == 0 {
		return append([]string(nil), c.knownTunnels...)
	}
	seen := map[string]struct{}{}
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			seen[v] = struct{}{}
		}
	}
	for serverName, srv := range c.Servers {
		srvLower := strings.ToLower(strings.TrimSpace(serverName))
		add(srvLower)
		for profileName, prof := range srv.Profiles {
			add(srvLower + "/" + profileName)
			if sel := strings.ToLower(firstNonEmpty(prof.Selector, prof.ProfileSelector)); sel != "" {
				// Include explicit server-scoped profile IDs (e.g. "amnezia-us-west")
				// while avoiding ambiguous bare country labels like "US".
				if strings.HasPrefix(sel, srvLower+"-") || strings.HasPrefix(sel, srvLower+"/") {
					add(sel)
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CatalogExpressions extracts raw DSL strings for every catalog entry.
func (c ProjectConfig) CatalogExpressions() (map[string]string, error) {
	if len(c.Catalog) == 0 {
		return map[string]string{}, nil
	}
	keys := make([]string, 0, len(c.Catalog))
	for k := range c.Catalog {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]string, len(c.Catalog))
	for _, k := range keys {
		expr, err := c.Catalog[k].EffectiveWhen()
		if err != nil {
			return nil, dsl.WithPath(err, "catalog."+k)
		}
		out[k] = expr
	}
	return out, nil
}

// ResolvedCatalog parses and acyclically resolves all catalog definitions.
func (c ProjectConfig) ResolvedCatalog() (map[string]*dsl.Expr, error) {
	raw, err := c.CatalogExpressions()
	if err != nil {
		return nil, err
	}
	return dsl.ParseAndResolveCatalog(raw)
}

// ValidateDSL validates catalog entries, routing.rules (top-level, server, profile),
// and fail_closed DSL rules, returning deterministic SPEC-007 refusal codes.
func (c ProjectConfig) ValidateDSL(strict bool) error {
	resolvedCatalog, err := c.ResolvedCatalog()
	if err != nil {
		return err
	}
	knownTunnels := c.KnownTunnels()

	// Validate tunnel references inside catalog entries even if not currently referenced.
	catKeys := make([]string, 0, len(resolvedCatalog))
	for id := range resolvedCatalog {
		catKeys = append(catKeys, id)
	}
	sort.Strings(catKeys)
	for _, id := range catKeys {
		if err := dsl.ValidateTunnels(resolvedCatalog[id], knownTunnels); err != nil {
			return dsl.WithPath(err, "catalog."+id)
		}
	}

	if err := validateRoutingRuleList("routing.rules", c.Routing.Rules, resolvedCatalog, knownTunnels); err != nil {
		return err
	}

	serverNames := make([]string, 0, len(c.Servers))
	for name := range c.Servers {
		serverNames = append(serverNames, name)
	}
	sort.Strings(serverNames)
	for _, srvName := range serverNames {
		srv := c.Servers[srvName]
		if srv.Routing != nil {
			if err := validateRoutingRuleList("servers."+srvName+".routing.rules", srv.Routing.Rules, resolvedCatalog, knownTunnels); err != nil {
				return err
			}
		}
		profNames := make([]string, 0, len(srv.Profiles))
		for p := range srv.Profiles {
			profNames = append(profNames, p)
		}
		sort.Strings(profNames)
		for _, profName := range profNames {
			prof := srv.Profiles[profName]
			if prof.Routing != nil {
				if err := validateRoutingRuleList("servers."+srvName+".profiles."+profName+".routing.rules", prof.Routing.Rules, resolvedCatalog, knownTunnels); err != nil {
					return err
				}
			}
		}
	}

	if c.FailClosed != nil {
		if strict && len(knownTunnels) > 0 && len(c.FailClosed.AllowedTunnels) > 0 {
			if err := dsl.ValidateTunnelList(c.FailClosed.AllowedTunnels, knownTunnels); err != nil {
				return dsl.WithPath(err, "fail_closed.allowed_tunnels")
			}
		}
		fcCatKeys := make([]string, 0, len(c.FailClosed.Catalog))
		for k := range c.FailClosed.Catalog {
			fcCatKeys = append(fcCatKeys, k)
		}
		sort.Strings(fcCatKeys)
		for _, k := range fcCatKeys {
			svc := c.FailClosed.Catalog[k]
			if err := validateFailClosedServiceDSL("fail_closed.catalog."+k, svc.When, svc.AllowedTunnels, resolvedCatalog, knownTunnels, strict); err != nil {
				return err
			}
		}
		for i, svc := range c.FailClosed.Rules {
			path := fmt.Sprintf("fail_closed.rules[%d]", i)
			if svc.Name != "" {
				path = "fail_closed.rules." + svc.Name
			}
			if err := validateFailClosedServiceDSL(path, svc.When, svc.AllowedTunnels, resolvedCatalog, knownTunnels, strict); err != nil {
				return err
			}
		}
		for i, ref := range c.FailClosed.Services {
			if ref.Service != nil {
				path := fmt.Sprintf("fail_closed.services[%d]", i)
				if err := validateFailClosedServiceDSL(path, ref.Service.When, ref.Service.AllowedTunnels, resolvedCatalog, knownTunnels, strict); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func compileCheckAllTunnelContexts(resolved *dsl.Expr, knownTunnels []string) error {
	contexts := [][]string{nil}
	for _, t := range knownTunnels {
		contexts = append(contexts, []string{t})
	}
	for _, active := range contexts {
		opts := dsl.CompileOptions{ActiveTunnels: active}
		if _, err := dsl.CompileSingBoxRoute(resolved, opts); err != nil {
			return err
		}
		if _, err := dsl.CompileSingBoxDNS(resolved, opts); err != nil {
			return err
		}
	}
	return nil
}

func validateFailClosedServiceDSL(path, when string, allowedTunnels []string, resolvedCatalog map[string]*dsl.Expr, knownTunnels []string, strict bool) error {
	if strict && len(knownTunnels) > 0 && len(allowedTunnels) > 0 {
		if err := dsl.ValidateTunnelList(allowedTunnels, knownTunnels); err != nil {
			return dsl.WithPath(err, path+".allowed_tunnels")
		}
	}
	if strings.TrimSpace(when) == "" {
		return nil
	}
	parsed, err := dsl.Parse(when)
	if err != nil {
		return dsl.WithPath(err, path+".when")
	}
	resolved, err := dsl.Resolve(parsed, resolvedCatalog)
	if err != nil {
		return dsl.WithPath(err, path+".when")
	}
	if err := dsl.ValidateTunnels(resolved, knownTunnels); err != nil {
		return dsl.WithPath(err, path+".when")
	}
	if err := compileCheckAllTunnelContexts(resolved, knownTunnels); err != nil {
		return dsl.WithPath(err, path+".when")
	}
	return nil
}

func validateRoutingRuleList(basePath string, rules []RoutingRule, resolvedCatalog map[string]*dsl.Expr, knownTunnels []string) error {
	seenIDs := make(map[string]struct{}, len(rules))
	for i, rule := range rules {
		rulePath := fmt.Sprintf("%s[%d]", basePath, i)
		id := strings.TrimSpace(rule.ID)
		if id == "" || id != rule.ID || !dsl.ValidCatalogID(id) {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid routing rule id %q", rule.ID)), rulePath)
		}
		rulePath = basePath + "." + id
		if _, dup := seenIDs[id]; dup {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("duplicate routing rule id %q", id)), rulePath)
		}
		seenIDs[id] = struct{}{}

		action := rule.NormalizedAction()
		switch action {
		case RoutingActionDirect, RoutingActionProxy, RoutingActionReject:
		default:
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid action %q (must be direct, proxy, or reject)", rule.Action)), rulePath)
		}
		if err := validateOutboundTag(rule.Outbound); err != nil {
			return dsl.WithPath(err, rulePath+".outbound")
		}
		if err := validateDNSServerTag(rule.DNSServer); err != nil {
			return dsl.WithPath(err, rulePath+".dns_server")
		}
		if action == RoutingActionReject && (strings.TrimSpace(rule.Outbound) != "" || strings.TrimSpace(rule.DNSServer) != "") {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL, "reject action must not set outbound or dns_server"), rulePath)
		}

		parsed, err := dsl.Parse(rule.When)
		if err != nil {
			return dsl.WithPath(err, rulePath+".when")
		}
		resolved, err := dsl.Resolve(parsed, resolvedCatalog)
		if err != nil {
			return dsl.WithPath(err, rulePath+".when")
		}
		if err := dsl.ValidateTunnels(resolved, knownTunnels); err != nil {
			return dsl.WithPath(err, rulePath+".when")
		}
		if err := compileCheckAllTunnelContexts(resolved, knownTunnels); err != nil {
			return dsl.WithPath(err, rulePath+".when")
		}
	}
	return nil
}

func validateOutboundTag(tag string) error {
	switch tag {
	case "", "direct", "proxy", "block":
		return nil
	default:
		return dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid outbound tag %q (allowed: direct, proxy, block)", tag))
	}
}

func validateDNSServerTag(tag string) error {
	switch tag {
	case "", "dns-direct", "dns-proxy":
		return nil
	default:
		return dsl.NewRefusal(dsl.RefusalInvalidDSL, fmt.Sprintf("invalid dns_server tag %q (allowed: dns-direct, dns-proxy)", tag))
	}
}

// LoadForEdit reads a config file without injecting synthetic defaults or
// rewriting relative paths, returning both the parsed struct and raw bytes.
func LoadForEdit(path string) (ProjectConfig, []byte, string, error) {
	resolvedPath, err := ResolveLoadPath(path)
	if err != nil {
		return ProjectConfig{}, nil, "", err
	}
	raw, err := os.ReadFile(resolvedPath)
	if err != nil {
		return ProjectConfig{}, nil, resolvedPath, err
	}
	var cfg ProjectConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ProjectConfig{}, nil, resolvedPath, err
	}
	return cfg, raw, resolvedPath, nil
}

// DecodeWithDefaults decodes raw config JSON onto DefaultForPath(resolvedPath),
// honoring Amnezia URL suppression and relative path resolution identically to Load.
func DecodeWithDefaults(raw []byte, resolvedPath string) (ProjectConfig, error) {
	cfg := DefaultForPath(resolvedPath)
	var modes struct {
		Source struct {
			Mode string `json:"mode"`
		} `json:"source"`
		DNS struct {
			ProxyResolver json.RawMessage `json:"proxy_resolver"`
		} `json:"dns"`
		Servers map[string]struct {
			Source struct {
				Mode string `json:"mode"`
			} `json:"source"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(raw, &modes); err != nil {
		return ProjectConfig{}, err
	}
	if hasRawJSONObject(modes.DNS.ProxyResolver) {
		cfg.DNS.ProxyResolver = ProxyDNSConfig{}
	}
	if strings.EqualFold(strings.TrimSpace(modes.Source.Mode), SourceModeAmnezia) {
		cfg.Source.URL = ""
	}
	for _, server := range modes.Servers {
		if strings.EqualFold(strings.TrimSpace(server.Source.Mode), SourceModeAmnezia) {
			cfg.Source.URL = ""
			break
		}
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ProjectConfig{}, err
	}
	return cfg, nil
}

// ValidateRawForPath validates raw config JSON bytes exactly as Load() would read
// them from path, returning the validated effective-ready ProjectConfig.
func ValidateRawForPath(raw []byte, path string, strict bool) (ProjectConfig, error) {
	resolvedPath, err := ResolveLoadPath(path)
	if err != nil {
		return ProjectConfig{}, err
	}
	loaded, err := DecodeWithDefaults(raw, resolvedPath)
	if err != nil {
		return ProjectConfig{}, err
	}
	if err := loaded.Validate(); err != nil {
		return ProjectConfig{}, err
	}
	if strict {
		if err := loaded.ValidateDSL(true); err != nil {
			return ProjectConfig{}, err
		}
	}
	loaded.resolveRelativePaths(filepath.Dir(resolvedPath))
	return loaded, nil
}

// ValidateForPath validates a raw edited ProjectConfig as if loaded from path.
func (c ProjectConfig) ValidateForPath(path string, strict bool) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = ValidateRawForPath(raw, path, strict)
	return err
}

// WriteRawAtomic0600 writes raw bytes atomically via temp file + 0600 chmod + fsync + rename.
func WriteRawAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".wave-tun-config-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// writeJSONAtomic writes formatted JSON atomically with strict 0600 permissions.
func writeJSONAtomic(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteRawAtomic0600(path, data)
}

// RuleEvalDetail captures the evaluation result and explain trace for one DSL rule.
type RuleEvalDetail struct {
	ID          string           `json:"id"`
	Enabled     bool             `json:"enabled"`
	When        string           `json:"when"`
	Action      string           `json:"action"`
	Outbound    string           `json:"outbound,omitempty"`
	DNSServer   string           `json:"dns_server,omitempty"`
	Description string           `json:"description,omitempty"`
	Matched     bool             `json:"matched"`
	DNSMatched  bool             `json:"dns_matched"`
	Trace       dsl.ExplainTrace `json:"trace"`
}

// GuardEvalDetail captures fail-closed guard evaluation for a target host/IP/tunnel.
type GuardEvalDetail struct {
	Enabled        bool              `json:"enabled"`
	Protected      bool              `json:"protected"`
	Blocked        bool              `json:"blocked"`
	MatchedService string            `json:"matched_service,omitempty"`
	AllowedTunnels []string          `json:"allowed_tunnels,omitempty"`
	Trace          *dsl.ExplainTrace `json:"trace,omitempty"`
}

// HostEvalResult is the full deterministic evaluation verdict for a host/IP/tunnel
// against the single-source-of-truth config, modeling both route and DNS stages
// in exact parity with sing-box.
type HostEvalResult struct {
	Host          string            `json:"host"`
	IPs           []string          `json:"ips,omitempty"`
	ActiveTunnels []string          `json:"active_tunnels,omitempty"`
	Action        string            `json:"action"`
	Outbound      string            `json:"outbound"`
	DNSServer     string            `json:"dns_server"`
	MatchedSource string            `json:"matched_source"`
	MatchedRuleID string            `json:"matched_rule_id,omitempty"`
	MatchedDetail string            `json:"matched_detail,omitempty"`
	Guard         GuardEvalDetail   `json:"guard"`
	Rules         []RuleEvalDetail  `json:"rules,omitempty"`
	WinningTrace  *dsl.ExplainTrace `json:"winning_trace,omitempty"`
}

// EvalHost evaluates a host/IP/tunnel across both route and DNS stages in exact
// parity with singbox.RenderWithOptions.
func (c ProjectConfig) EvalHost(host string, ips []netip.Addr, activeTunnels []string) (HostEvalResult, error) {
	resolvedCatalog, err := c.ResolvedCatalog()
	if err != nil {
		return HostEvalResult{}, err
	}
	normHost := dsl.NormalizeHost(host)
	allIPs := make([]netip.Addr, 0, len(ips)+1)
	ipStrings := make([]string, 0, len(ips)+1)
	for _, ip := range ips {
		if ip.IsValid() {
			u := ip.Unmap()
			allIPs = append(allIPs, u)
			ipStrings = append(ipStrings, u.String())
		}
	}
	if addr, perr := netip.ParseAddr(normHost); perr == nil {
		u := addr.Unmap()
		if !slices.Contains(allIPs, u) {
			allIPs = append(allIPs, u)
			ipStrings = append(ipStrings, u.String())
		}
	}

	evalCtx := dsl.EvalContext{
		Host:          normHost,
		IPs:           allIPs,
		ActiveTunnels: append([]string(nil), activeTunnels...),
	}

	res := HostEvalResult{
		Host:          normHost,
		IPs:           ipStrings,
		ActiveTunnels: append([]string(nil), activeTunnels...),
		Action:        RoutingActionProxy,
		Outbound:      "proxy",
		DNSServer:     "dns-proxy",
		MatchedSource: "default",
	}

	// 1. Evaluate fail_closed guard policy independently for route stage and DNS stage.
	bypassExcludes := c.NormalizedBypassExcludes()
	var (
		routeGuardProxyName  string
		routeGuardProxyTrace *dsl.ExplainTrace
		dnsGuardBlocked      bool
		dnsGuardProxyExc     bool
	)
	if c.FailClosed != nil {
		fcPolicy, fcErr := c.FailClosedPolicy()
		if fcErr != nil {
			return HostEvalResult{}, fcErr
		}
		res.Guard.Enabled = fcPolicy.Enabled
		res.Guard.AllowedTunnels = append([]string(nil), fcPolicy.AllowedTunnels...)
		if fcPolicy.Enabled {
			for _, svc := range fcPolicy.Services {
				domainMatched := false
				for _, d := range append(append([]string(nil), svc.Domains...), svc.Hosts...) {
					if evalSuffixMatch(normHost, d) {
						domainMatched = true
						break
					}
				}
				cidrMatched := false
				for _, cidr := range svc.CIDRs {
					if pfx, perr := netip.ParsePrefix(cidr); perr == nil {
						for _, ip := range allIPs {
							if pfx.Contains(ip) {
								cidrMatched = true
								break
							}
						}
					}
					if cidrMatched {
						break
					}
				}
				whenRouteMatched := false
				whenDNSMatched := false
				var whenTrace *dsl.ExplainTrace
				if strings.TrimSpace(svc.When) != "" {
					parsed, perr := dsl.Parse(svc.When)
					if perr != nil {
						return HostEvalResult{}, dsl.WithPath(perr, "fail_closed."+svc.Name+".when")
					}
					resolved, rerr := dsl.Resolve(parsed, resolvedCatalog)
					if rerr != nil {
						return HostEvalResult{}, dsl.WithPath(rerr, "fail_closed."+svc.Name+".when")
					}
					ok, tr := resolved.Eval(evalCtx)
					if ok {
						whenRouteMatched = true
						trCopy := tr
						whenTrace = &trCopy
					}
					if dok, _ := resolved.EvalDNS(evalCtx); dok {
						whenDNSMatched = true
					}
				}

				routeMatched := domainMatched || cidrMatched || whenRouteMatched
				dnsMatched := domainMatched || whenDNSMatched
				if !routeMatched && !dnsMatched {
					continue
				}

				res.Guard.Protected = true
				if res.Guard.MatchedService == "" {
					res.Guard.MatchedService = svc.Name
					res.Guard.Trace = whenTrace
				}

				if len(svc.AllowedTunnels) > 0 {
					disallowed := len(activeTunnels) > 0 && !svc.AllowsTunnel(activeTunnels...)
					if disallowed {
						if dnsMatched {
							dnsGuardBlocked = true
						}
						if routeMatched && !res.Guard.Blocked {
							res.Guard.Blocked = true
							res.Guard.MatchedService = svc.Name
							res.Guard.Trace = whenTrace
							res.Action = RoutingActionReject
							res.Outbound = "reject"
							res.MatchedSource = "fail_closed"
							res.MatchedRuleID = svc.Name
							res.MatchedDetail = fmt.Sprintf("active tunnel not in allowed_tunnels %v", svc.AllowedTunnels)
							res.WinningTrace = whenTrace
						}
					} else {
						if dnsMatched {
							dnsGuardProxyExc = true
						}
						if routeMatched && routeGuardProxyName == "" {
							routeGuardProxyName = svc.Name
							routeGuardProxyTrace = whenTrace
						}
					}
				} else if whenRouteMatched || whenDNSMatched {
					// Pure `when` guard without allowed_tunnels (e.g. embeds not(inTunnel(...))):
					// matches act as reject rules in singbox/dsl_compile.go.
					if whenDNSMatched {
						dnsGuardBlocked = true
					}
					if whenRouteMatched && !res.Guard.Blocked {
						res.Guard.Blocked = true
						res.Guard.MatchedService = svc.Name
						res.Guard.Trace = whenTrace
						res.Action = RoutingActionReject
						res.Outbound = "reject"
						res.MatchedSource = "fail_closed"
						res.MatchedRuleID = svc.Name
						res.MatchedDetail = "matched fail_closed when predicate"
						res.WinningTrace = whenTrace
					}
				}
			}
		}
	}

	// Evaluate all routing.rules for both route and DNS stages.
	rules := c.RoutingRules()
	var firstMatchedRouteRule *RuleEvalDetail
	var firstMatchedDNSRule *RuleEvalDetail
	for _, r := range rules {
		detail := RuleEvalDetail{
			ID:          r.ID,
			Enabled:     r.IsEnabled(),
			When:        r.When,
			Action:      r.NormalizedAction(),
			Outbound:    r.EffectiveOutbound(),
			DNSServer:   r.EffectiveDNSServer(),
			Description: r.Description,
		}
		parsed, perr := dsl.Parse(r.When)
		if perr != nil {
			return HostEvalResult{}, dsl.WithPath(perr, "routing.rules."+r.ID+".when")
		}
		resolved, rerr := dsl.Resolve(parsed, resolvedCatalog)
		if rerr != nil {
			return HostEvalResult{}, dsl.WithPath(rerr, "routing.rules."+r.ID+".when")
		}
		ok, tr := resolved.Eval(evalCtx)
		dok, _ := resolved.EvalDNS(evalCtx)
		detail.Matched = ok
		detail.DNSMatched = dok
		detail.Trace = tr
		res.Rules = append(res.Rules, detail)
		if detail.Enabled && detail.Matched && firstMatchedRouteRule == nil {
			cp := detail
			firstMatchedRouteRule = &cp
		}
		if detail.Enabled && detail.DNSMatched && firstMatchedDNSRule == nil {
			cp := detail
			firstMatchedDNSRule = &cp
		}
	}

	// Compute DNS stage verdict independently (exact parity with sing-box dns.rules).
	res.DNSServer = computeDNSVerdict(normHost, dnsGuardBlocked, dnsGuardProxyExc, bypassExcludes, firstMatchedDNSRule, c.NormalizedBypassSuffixes())

	if res.Guard.Blocked {
		return res, nil
	}

	// 2. Route stage: proxy exceptions (allowed guard services + bypass_exclude_suffixes).
	if routeGuardProxyName != "" {
		res.Action = RoutingActionProxy
		res.Outbound = "proxy"
		res.MatchedSource = "fail_closed_proxy_exception"
		res.MatchedRuleID = routeGuardProxyName
		res.MatchedDetail = "guarded service forced through proxy"
		res.WinningTrace = routeGuardProxyTrace
		return res, nil
	}
	for _, ex := range bypassExcludes {
		if evalSuffixMatch(normHost, ex) {
			res.Action = RoutingActionProxy
			res.Outbound = "proxy"
			res.MatchedSource = "bypass_exclude_suffixes"
			res.MatchedDetail = ex
			return res, nil
		}
	}

	// 3. Route stage: DSL routing.rules (in configured order).
	if firstMatchedRouteRule != nil {
		res.Action = firstMatchedRouteRule.Action
		res.Outbound = firstMatchedRouteRule.Outbound
		if res.Action == RoutingActionReject {
			res.Outbound = "reject"
		}
		res.MatchedSource = "routing.rules"
		res.MatchedRuleID = firstMatchedRouteRule.ID
		res.MatchedDetail = firstMatchedRouteRule.When
		tr := firstMatchedRouteRule.Trace
		res.WinningTrace = &tr
		return res, nil
	}

	// 4. Route stage: legacy bypass_suffixes.
	for _, suffix := range c.NormalizedBypassSuffixes() {
		if evalSuffixMatch(normHost, suffix) {
			res.Action = RoutingActionDirect
			res.Outbound = "direct"
			res.MatchedSource = "bypass_suffixes"
			res.MatchedDetail = suffix
			return res, nil
		}
	}

	// 5. Route stage: legacy direct routes (CIDRs).
	for _, route := range c.NormalizedRoutes() {
		if pfx, perr := netip.ParsePrefix(route); perr == nil {
			for _, ip := range allIPs {
				if pfx.Contains(ip) {
					res.Action = RoutingActionDirect
					res.Outbound = "direct"
					res.MatchedSource = "routes"
					res.MatchedDetail = route
					return res, nil
				}
			}
		}
	}

	return res, nil
}

func computeDNSVerdict(normHost string, guardBlocked, guardProxyExc bool, bypassExcludes []string, firstDNSRule *RuleEvalDetail, bypassSuffixes []string) string {
	if guardBlocked {
		return "reject"
	}
	if guardProxyExc {
		return "dns-proxy"
	}
	for _, ex := range bypassExcludes {
		if evalSuffixMatch(normHost, ex) {
			return "dns-proxy"
		}
	}
	if firstDNSRule != nil {
		if firstDNSRule.Action == RoutingActionReject {
			return "reject"
		}
		return firstDNSRule.DNSServer
	}
	for _, suffix := range bypassSuffixes {
		if evalSuffixMatch(normHost, suffix) {
			return "dns-direct"
		}
	}
	return "dns-proxy"
}

func evalSuffixMatch(host, suffix string) bool {
	if host == "" || suffix == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(suffix))
	if strings.HasPrefix(s, ".") {
		return strings.HasSuffix(host, s)
	}
	return host == s || strings.HasSuffix(host, "."+s)
}

package dsl

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ParseAndResolveCatalog parses all raw catalog expressions and verifies that
// all inter-catalog references exist and are strictly acyclic.
func ParseAndResolveCatalog(raw map[string]string) (map[string]*Expr, error) {
	if len(raw) == 0 {
		return map[string]*Expr{}, nil
	}
	keys := make([]string, 0, len(raw))
	for id := range raw {
		keys = append(keys, id)
	}
	sort.Strings(keys)

	parsed := make(map[string]*Expr, len(raw))
	for _, id := range keys {
		if !ValidCatalogID(id) {
			return nil, WithPath(NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid catalog entry ID %q", id)), "catalog."+id)
		}
		expr, err := Parse(raw[id])
		if err != nil {
			return nil, WithPath(err, "catalog."+id)
		}
		parsed[id] = expr
	}

	resolved := make(map[string]*Expr, len(parsed))
	for _, id := range keys {
		nodes := 0
		exp, err := resolveWithStack(parsed[id], parsed, []string{id}, 0, &nodes)
		if err != nil {
			return nil, WithPath(err, "catalog."+id)
		}
		exp.ResolvedRefID = id
		resolved[id] = exp
	}
	return resolved, nil
}

// Resolve expands all ref("<id>") nodes in expr against parsedCatalog, rejecting
// unknown refs with refusal_unknown_ref, cycles with refusal_cycle_detected,
// and exponential DAG expansion exceeding MaxResolvedNodes with refusal_invalid_dsl.
// Diamond DAGs within the node budget are permitted.
func Resolve(expr *Expr, parsedCatalog map[string]*Expr) (*Expr, error) {
	if expr == nil {
		return nil, NewRefusal(RefusalInvalidDSL, "nil predicate expression")
	}
	nodes := 0
	return resolveWithStack(expr, parsedCatalog, nil, 0, &nodes)
}

func resolveWithStack(expr *Expr, catalog map[string]*Expr, stack []string, depth int, nodes *int) (*Expr, error) {
	if depth > MaxResolveDepth {
		return nil, NewRefusal(RefusalCycleDetected, fmt.Sprintf("catalog reference expansion exceeded max depth %d", MaxResolveDepth))
	}
	*nodes++
	if *nodes > MaxResolvedNodes {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("expanded predicate AST exceeds max node budget %d", MaxResolvedNodes))
	}
	switch expr.Op {
	case OpRef:
		id := expr.Ref
		if idx := slices.Index(stack, id); idx >= 0 {
			chain := append(append([]string(nil), stack[idx:]...), id)
			return nil, NewRefusal(RefusalCycleDetected, fmt.Sprintf("cyclic catalog reference: %s", strings.Join(chain, " -> ")))
		}
		target, ok := catalog[id]
		if !ok || target == nil {
			return nil, NewRefusal(RefusalUnknownRef, fmt.Sprintf("unknown catalog ref %q", id))
		}
		nextStack := append(append([]string(nil), stack...), id)
		expanded, err := resolveWithStack(target, catalog, nextStack, depth+1, nodes)
		if err != nil {
			return nil, err
		}
		expanded.ResolvedRefID = id
		return expanded, nil

	case OpAll, OpAny, OpNot:
		cp := &Expr{
			Op:            expr.Op,
			ResolvedRefID: expr.ResolvedRefID,
			Args:          make([]*Expr, len(expr.Args)),
		}
		for i, child := range expr.Args {
			resolvedChild, err := resolveWithStack(child, catalog, stack, depth, nodes)
			if err != nil {
				return nil, err
			}
			cp.Args[i] = resolvedChild
		}
		return cp, nil

	default:
		return expr.Clone(), nil
	}
}

func knownTunnelLookupSet(knownTunnels []string) map[string]struct{} {
	knownSet := make(map[string]struct{}, len(knownTunnels)*2)
	for _, t := range knownTunnels {
		v := strings.ToLower(strings.TrimSpace(t))
		if v == "" {
			continue
		}
		knownSet[v] = struct{}{}
		if strings.Contains(v, "/") {
			knownSet[strings.ReplaceAll(v, "/", "-")] = struct{}{}
		}
	}
	return knownSet
}

// ValidateTunnels checks that every inTunnel(...) value in expr matches at least
// one known configured tunnel identifier (e.g. "amnezia", "amnezia/us", "amnezia-us",
// or a configured server-scoped profile selector). Unknown tunnels fail with
// refusal_unknown_tunnel.
func ValidateTunnels(expr *Expr, knownTunnels []string) error {
	if expr == nil {
		return nil
	}
	knownSet := knownTunnelLookupSet(knownTunnels)
	for _, ref := range expr.TunnelRefs() {
		v := strings.ToLower(strings.TrimSpace(ref))
		if _, ok := knownSet[v]; !ok {
			return NewRefusal(RefusalUnknownTunnel, fmt.Sprintf("unknown tunnel %q", ref))
		}
	}
	return nil
}

// ValidateTunnelList validates a list of tunnel identifiers (such as allowed_tunnels)
// against knownTunnels, returning refusal_unknown_tunnel for any unrecognized entry.
func ValidateTunnelList(tunnels []string, knownTunnels []string) error {
	knownSet := knownTunnelLookupSet(knownTunnels)
	for _, raw := range tunnels {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if _, ok := knownSet[v]; !ok {
			return NewRefusal(RefusalUnknownTunnel, fmt.Sprintf("unknown tunnel %q", raw))
		}
	}
	return nil
}

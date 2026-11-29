package dsl

import (
	"fmt"
	"regexp"
)

// CompileOptions controls compilation of a resolved DSL AST to native sing-box rules.
type CompileOptions struct {
	// ActiveTunnels lists active tunnel identifiers (e.g. "amnezia/us", "amnezia", "amnezia-us-west")
	// used to partial-evaluate inTunnel(...) predicates at render time.
	ActiveTunnels []string
}

// CompiledSingBoxRule is the result of compiling a DSL predicate for sing-box route or DNS rules.
type CompiledSingBoxRule struct {
	// Rule is the native sing-box rule map (atomic or {"type":"logical","mode":"and"|"or",...}),
	// without action/outbound/server attached yet. Nil when NeverMatch or AlwaysMatch is true.
	Rule map[string]any
	// AlwaysMatch is true when the predicate simplified to constant true (e.g. inTunnel matched).
	AlwaysMatch bool
	// NeverMatch is true when the predicate simplified to constant false or cannot be evaluated
	// in the target stage (e.g. pure inCIDR in dns.rules).
	NeverMatch bool
}

type simKind int

const (
	simExpr simKind = iota
	simTrue
	simFalse
	simUnknown
)

type simNode struct {
	kind simKind
	expr *Expr
}

// EvalDNS evaluates Expr for DNS query routing using the exact same Kleene
// 3-valued DNS projection as CompileSingBoxDNS (so pure/conjunctive inCIDR
// rules do not claim a DNS match before resolution).
func (e *Expr) EvalDNS(ctx EvalContext) (bool, ExplainTrace) {
	if e == nil {
		return false, ExplainTrace{Op: "nil", Matched: false, Reason: "nil expression"}
	}
	sim, err := simplifyForSingBox(e, CompileOptions{ActiveTunnels: ctx.ActiveTunnels}, true, false)
	if err != nil {
		return false, ExplainTrace{Op: string(e.Op), Matched: false, Reason: err.Error()}
	}
	switch sim.kind {
	case simTrue:
		return true, ExplainTrace{Op: string(e.Op), Matched: true, Reason: "simplified to unconditional DNS match for active tunnel"}
	case simFalse, simUnknown:
		return false, ExplainTrace{Op: string(e.Op), Matched: false, Reason: "not applicable at DNS query stage"}
	case simExpr:
		return sim.expr.Eval(EvalContext{
			Host:          ctx.Host,
			ActiveTunnels: ctx.ActiveTunnels,
		})
	default:
		return false, ExplainTrace{Op: string(e.Op), Matched: false, Reason: "unexpected DNS projection state"}
	}
}

// CompileSingBoxRoute compiles a resolved DSL Expr into a native sing-box route rule predicate.
func CompileSingBoxRoute(expr *Expr, opts CompileOptions) (CompiledSingBoxRule, error) {
	return compileSingBox(expr, opts, false)
}

// CompileSingBoxDNS compiles a resolved DSL Expr into a native sing-box DNS rule predicate.
// Network-only predicates (inCIDR) are projected using Kleene 3-valued logic so DNS rules
// never emit invalid or over-matching pre-resolution IP filters.
func CompileSingBoxDNS(expr *Expr, opts CompileOptions) (CompiledSingBoxRule, error) {
	return compileSingBox(expr, opts, true)
}

func compileSingBox(expr *Expr, opts CompileOptions, dnsStage bool) (CompiledSingBoxRule, error) {
	if expr == nil {
		return CompiledSingBoxRule{}, NewRefusal(RefusalInvalidDSL, "cannot compile nil expression")
	}
	sim, err := simplifyForSingBox(expr, opts, dnsStage, false)
	if err != nil {
		return CompiledSingBoxRule{}, err
	}
	switch sim.kind {
	case simTrue:
		return CompiledSingBoxRule{AlwaysMatch: true}, nil
	case simFalse, simUnknown:
		return CompiledSingBoxRule{NeverMatch: true}, nil
	case simExpr:
		rule, err := emitSingBoxRule(sim.expr)
		if err != nil {
			return CompiledSingBoxRule{}, err
		}
		return CompiledSingBoxRule{Rule: rule}, nil
	default:
		return CompiledSingBoxRule{}, NewRefusal(RefusalInvalidDSL, "unexpected simplified AST state")
	}
}

func simplifyForSingBox(e *Expr, opts CompileOptions, dnsStage bool, negated bool) (simNode, error) {
	switch e.Op {
	case OpRef:
		return simNode{}, NewRefusal(RefusalUnknownRef, fmt.Sprintf("cannot compile unresolved catalog ref %q", e.Ref))

	case OpInTunnel:
		if MatchTunnelRule(e.Values, opts.ActiveTunnels...) {
			return simNode{kind: simTrue}, nil
		}
		return simNode{kind: simFalse}, nil

	case OpInCIDR:
		if dnsStage {
			return simNode{kind: simUnknown}, nil
		}
		return simNode{kind: simExpr, expr: e}, nil

	case OpHasSuffix, OpHasPrefix, OpLabelPrefix, OpContains, OpEquals, OpMatches:
		return simNode{kind: simExpr, expr: e}, nil

	case OpNot:
		if len(e.Args) != 1 {
			return simNode{}, NewRefusal(RefusalInvalidDSL, "not requires exactly 1 child expression")
		}
		child, err := simplifyForSingBox(e.Args[0], opts, dnsStage, !negated)
		if err != nil {
			return simNode{}, err
		}
		switch child.kind {
		case simTrue:
			return simNode{kind: simFalse}, nil
		case simFalse:
			return simNode{kind: simTrue}, nil
		case simUnknown:
			return simNode{kind: simUnknown}, nil
		case simExpr:
			if child.expr.Op == OpNot && len(child.expr.Args) == 1 {
				return simNode{kind: simExpr, expr: child.expr.Args[0]}, nil
			}
			return simNode{kind: simExpr, expr: &Expr{Op: OpNot, Args: []*Expr{child.expr}}}, nil
		}

	case OpAll:
		var kept []*Expr
		hasUnknown := false
		for _, arg := range e.Args {
			child, err := simplifyForSingBox(arg, opts, dnsStage, negated)
			if err != nil {
				return simNode{}, err
			}
			switch child.kind {
			case simFalse:
				return simNode{kind: simFalse}, nil
			case simTrue:
				continue
			case simUnknown:
				hasUnknown = true
			case simExpr:
				if child.expr.Op == OpAll {
					kept = append(kept, child.expr.Args...)
				} else {
					kept = append(kept, child.expr)
				}
			}
		}
		// Under positive polarity, A && Unknown is never guaranteed true in DNS.
		// Under negative polarity, !(A && Unknown) == !A || !Unknown, so !A is
		// still sound whenever at least one domain conjunct remains.
		if hasUnknown && !negated {
			return simNode{kind: simUnknown}, nil
		}
		if len(kept) == 0 {
			if hasUnknown {
				return simNode{kind: simUnknown}, nil
			}
			return simNode{kind: simTrue}, nil
		}
		if len(kept) == 1 {
			return simNode{kind: simExpr, expr: kept[0]}, nil
		}
		return simNode{kind: simExpr, expr: &Expr{Op: OpAll, Args: kept}}, nil

	case OpAny:
		var kept []*Expr
		hasUnknown := false
		for _, arg := range e.Args {
			child, err := simplifyForSingBox(arg, opts, dnsStage, negated)
			if err != nil {
				return simNode{}, err
			}
			switch child.kind {
			case simTrue:
				return simNode{kind: simTrue}, nil
			case simFalse:
				continue
			case simUnknown:
				hasUnknown = true
			case simExpr:
				if child.expr.Op == OpAny {
					kept = append(kept, child.expr.Args...)
				} else {
					kept = append(kept, child.expr)
				}
			}
		}
		// Under negative polarity, !(A || Unknown) == !A && !Unknown is never
		// guaranteed true in DNS. Under positive polarity, A || Unknown holds
		// whenever any known domain disjunct matches.
		if hasUnknown && negated {
			return simNode{kind: simUnknown}, nil
		}
		if len(kept) == 0 {
			if hasUnknown {
				return simNode{kind: simUnknown}, nil
			}
			return simNode{kind: simFalse}, nil
		}
		if len(kept) == 1 {
			return simNode{kind: simExpr, expr: kept[0]}, nil
		}
		return simNode{kind: simExpr, expr: &Expr{Op: OpAny, Args: kept}}, nil
	}
	return simNode{}, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unsupported operator %q", e.Op))
}

func emitSingBoxRule(e *Expr) (map[string]any, error) {
	switch e.Op {
	case OpHasSuffix:
		return map[string]any{
			"domain_suffix": append([]string(nil), e.Values...),
		}, nil

	case OpHasPrefix:
		regexes := make([]string, len(e.Values))
		for i, p := range e.Values {
			regexes[i] = "^" + regexp.QuoteMeta(p)
		}
		return map[string]any{
			"domain_regex": regexes,
		}, nil

	case OpLabelPrefix:
		return map[string]any{
			"domain_regex": []string{labelPrefixRegex(e.Values)},
		}, nil

	case OpContains:
		return map[string]any{
			"domain_keyword": append([]string(nil), e.Values...),
		}, nil

	case OpEquals:
		return map[string]any{
			"domain": append([]string(nil), e.Values...),
		}, nil

	case OpMatches:
		return map[string]any{
			"domain_regex": append([]string(nil), e.Values...),
		}, nil

	case OpInCIDR:
		return map[string]any{
			"ip_cidr": append([]string(nil), e.Values...),
		}, nil

	case OpNot:
		if len(e.Args) != 1 {
			return nil, NewRefusal(RefusalInvalidDSL, "not requires exactly 1 child expression")
		}
		child, err := emitSingBoxRule(e.Args[0])
		if err != nil {
			return nil, err
		}
		if inv, ok := child["invert"].(bool); ok && inv {
			delete(child, "invert")
		} else {
			child["invert"] = true
		}
		return child, nil

	case OpAll, OpAny:
		mode := "and"
		if e.Op == OpAny {
			mode = "or"
		}
		subRules := make([]any, 0, len(e.Args))
		for _, arg := range e.Args {
			sub, err := emitSingBoxRule(arg)
			if err != nil {
				return nil, err
			}
			subRules = append(subRules, sub)
		}
		return map[string]any{
			"type":  "logical",
			"mode":  mode,
			"rules": subRules,
		}, nil

	default:
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("cannot emit sing-box rule for operator %q", e.Op))
	}
}

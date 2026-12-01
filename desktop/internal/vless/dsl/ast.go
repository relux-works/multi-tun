package dsl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Op identifies a canonical algebraic predicate DSL operator.
type Op string

const (
	OpAll         Op = "satisfiesAll"
	OpAny         Op = "satisfiesAny"
	OpNot         Op = "not"
	OpHasSuffix   Op = "hasSuffix"
	OpHasPrefix   Op = "hasPrefix"
	OpLabelPrefix Op = "labelPrefix"
	OpContains    Op = "contains"
	OpEquals      Op = "equals"
	OpMatches     Op = "matches"
	OpInCIDR      Op = "inCIDR"
	OpInTunnel    Op = "inTunnel"
	OpRef         Op = "ref"
)

// Expr is a validated AST node in the WaveTun predicate DSL.
// A resolved Expr may still retain RefID provenance when expanded from a catalog ref.
type Expr struct {
	Op     Op       `json:"op"`
	Args   []*Expr  `json:"args,omitempty"`
	Values []string `json:"values,omitempty"`
	Ref    string   `json:"id,omitempty"`

	// ResolvedRefID records the catalog ID from which this resolved subtree was expanded.
	ResolvedRefID string `json:"-"`

	// Precompiled matchers populated during validation.
	regexps  []*regexp.Regexp
	prefixes []netip.Prefix
}

// OperatorSpec describes a DSL operator for schema discovery and agent guides.
type OperatorSpec struct {
	Name           string   `json:"name"`
	Aliases        []string `json:"aliases,omitempty"`
	Category       string   `json:"category"`
	OptionalTarget string   `json:"optional_target,omitempty"`
	ValueKind      string   `json:"value_kind"`
	MinArgs        int      `json:"min_args"`
	MaxArgs        int      `json:"max_args,omitempty"` // 0 means variadic
	SingBoxTarget  string   `json:"singbox_target"`
	Description    string   `json:"description"`
	Example        string   `json:"example"`
}

// SchemaOperators returns the closed catalog of supported DSL operators.
func SchemaOperators() []OperatorSpec {
	return []OperatorSpec{
		{
			Name:          string(OpAll),
			Aliases:       []string{"all"},
			Category:      "combinator",
			ValueKind:     "expr",
			MinArgs:       1,
			SingBoxTarget: `{"type":"logical","mode":"and","rules":[...]}`,
			Description:   "Matches when all child predicates evaluate to true.",
			Example:       `satisfiesAll(hasSuffix(".com"), labelPrefix("fin-", "banka"))`,
		},
		{
			Name:          string(OpAny),
			Aliases:       []string{"any"},
			Category:      "combinator",
			ValueKind:     "expr",
			MinArgs:       1,
			SingBoxTarget: `{"type":"logical","mode":"or","rules":[...]}`,
			Description:   "Matches when any child predicate evaluates to true.",
			Example:       `satisfiesAny(labelPrefix("fin-", "banka"), contains("fin-static"))`,
		},
		{
			Name:          string(OpNot),
			Category:      "combinator",
			ValueKind:     "expr",
			MinArgs:       1,
			MaxArgs:       1,
			SingBoxTarget: `{"invert":true,...}`,
			Description:   "Negates a single child predicate.",
			Example:       `not(inTunnel("amnezia/us", "phantombot/us"))`,
		},
		{
			Name:           string(OpHasSuffix),
			Aliases:        []string{"suffix"},
			Category:       "host",
			OptionalTarget: "host",
			ValueKind:      "domain_suffix",
			MinArgs:        1,
			SingBoxTarget:  `{"domain_suffix":[...]}`,
			Description:    "Matches domain suffix (leading '.' matches subdomains; bare domain matches apex and subdomains).",
			Example:        `hasSuffix(".com", ".st")`,
		},
		{
			Name:           string(OpHasPrefix),
			Aliases:        []string{"prefix"},
			Category:       "host",
			OptionalTarget: "host",
			ValueKind:      "hostname_prefix",
			MinArgs:        1,
			SingBoxTarget:  `{"domain_regex":["^<escaped>"]}`,
			Description:    "Matches full hostname prefix.",
			Example:        `hasPrefix("secure.")`,
		},
		{
			Name:           string(OpLabelPrefix),
			Category:       "host",
			OptionalTarget: "host",
			ValueKind:      "label_prefix",
			MinArgs:        1,
			SingBoxTarget:  `{"domain_regex":["(^|\\.)(p1|p2)[^.]*"]}`,
			Description:    "Matches when any dot-separated hostname label starts with one of the prefixes.",
			Example:        `labelPrefix("fin-", "banka", "bankb", "fina", "finb", "finx")`,
		},
		{
			Name:           string(OpContains),
			Aliases:        []string{"keyword"},
			Category:       "host",
			OptionalTarget: "host",
			ValueKind:      "substring",
			MinArgs:        1,
			SingBoxTarget:  `{"domain_keyword":[...]}`,
			Description:    "Matches when normalized hostname contains any substring.",
			Example:        `contains("banka", "fin-static")`,
		},
		{
			Name:           string(OpEquals),
			Aliases:        []string{"domain"},
			Category:       "host",
			OptionalTarget: "host",
			ValueKind:      "exact_domain",
			MinArgs:        1,
			SingBoxTarget:  `{"domain":[...]}`,
			Description:    "Matches exact normalized domain name.",
			Example:        `equals("secure.banka-online.com")`,
		},
		{
			Name:           string(OpMatches),
			Aliases:        []string{"regex"},
			Category:       "host",
			OptionalTarget: "host",
			ValueKind:      "re2_regex",
			MinArgs:        1,
			SingBoxTarget:  `{"domain_regex":[...]}`,
			Description:    "Matches normalized hostname against Go/RE2 regular expression(s).",
			Example:        `matches("(^|\\.)fin(a|-static)[^.]*\\.com$")`,
		},
		{
			Name:           string(OpInCIDR),
			Aliases:        []string{"cidr"},
			Category:       "network",
			OptionalTarget: "ip",
			ValueKind:      "cidr",
			MinArgs:        1,
			SingBoxTarget:  `{"ip_cidr":[...]} (route.rules)`,
			Description:    "Matches destination IP against CIDR prefix(es).",
			Example:        `inCIDR("91.77.167.0/24", "198.206.134.106/32")`,
		},
		{
			Name:           string(OpInTunnel),
			Category:       "context",
			OptionalTarget: "tunnel",
			ValueKind:      "tunnel_pattern",
			MinArgs:        1,
			SingBoxTarget:  "partial-evaluated at sing-box render time against active tunnel",
			Description:    "Matches active tunnel profile identifier(s) such as amnezia/us or phantombot/us.",
			Example:        `inTunnel("amnezia/us", "phantombot/us")`,
		},
		{
			Name:          string(OpRef),
			Category:      "catalog",
			ValueKind:     "catalog_id",
			MinArgs:       1,
			MaxArgs:       1,
			SingBoxTarget: "expanded acyclically from config.json -> catalog",
			Description:   "References a reusable named predicate in config.json -> catalog.",
			Example:       `ref("ru-banks")`,
		},
	}
}

type jsonExprWire struct {
	Op     string          `json:"op"`
	Args   []*jsonExprWire `json:"args,omitempty"`
	Expr   *jsonExprWire   `json:"expr,omitempty"`
	Values []string        `json:"values,omitempty"`
	Value  string          `json:"value,omitempty"`
	ID     string          `json:"id,omitempty"`
}

// ParseJSON parses and strictly validates a JSON AST predicate representation.
func ParseJSON(data []byte) (*Expr, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, NewRefusal(RefusalInvalidDSL, "empty JSON AST")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var wire jsonExprWire
	if err := dec.Decode(&wire); err != nil {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid JSON AST: %v", err))
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, NewRefusal(RefusalInvalidDSL, "unexpected trailing JSON token after AST")
	}
	return compileJSONWire(&wire, 0)
}

// UnmarshalDSLString decodes a JSON field that may be either a concise DSL string
// or a native JSON AST object, returning the DSL string (canonicalized when JSON AST).
func UnmarshalDSLString(data []byte) (string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid DSL string: %v", err))
		}
		return s, nil
	}
	if trimmed[0] == '{' {
		expr, err := ParseJSON(trimmed)
		if err != nil {
			return "", err
		}
		return expr.String(), nil
	}
	return "", NewRefusal(RefusalInvalidDSL, "predicate must be a DSL string or JSON AST object")
}

func compileJSONWire(w *jsonExprWire, depth int) (*Expr, error) {
	if w == nil {
		return nil, NewRefusal(RefusalInvalidDSL, "null AST node")
	}
	if depth > MaxParseDepth {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("expression exceeds max nesting depth %d", MaxParseDepth))
	}
	op, ok := canonicalOp(strings.TrimSpace(w.Op))
	if !ok {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unknown operator %q", w.Op))
	}
	switch op {
	case OpAll, OpAny, OpNot:
		if len(w.Values) > 0 || w.Value != "" || w.ID != "" {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s does not accept values/value/id fields", op))
		}
		childrenWire := w.Args
		if w.Expr != nil {
			if op != OpNot || len(childrenWire) > 0 {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s: expr field is only valid for not without args", op))
			}
			childrenWire = []*jsonExprWire{w.Expr}
		}
		children := make([]*Expr, 0, len(childrenWire))
		for _, child := range childrenWire {
			compiled, err := compileJSONWire(child, depth+1)
			if err != nil {
				return nil, err
			}
			children = append(children, compiled)
		}
		return buildCombinator(op, children)
	case OpRef:
		if len(w.Args) > 0 || w.Expr != nil {
			return nil, NewRefusal(RefusalInvalidDSL, "ref does not accept child AST args")
		}
		var vals []string
		if w.ID != "" {
			vals = append(vals, w.ID)
		}
		if w.Value != "" {
			vals = append(vals, w.Value)
		}
		vals = append(vals, w.Values...)
		return buildRef(vals)
	default:
		if len(w.Args) > 0 || w.Expr != nil || w.ID != "" {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s does not accept child AST args or id", op))
		}
		vals := append([]string(nil), w.Values...)
		if w.Value != "" {
			vals = append(vals, w.Value)
		}
		return buildValuePredicate(op, vals)
	}
}

// MarshalJSON encodes Expr in canonical JSON AST format.
func (e *Expr) MarshalJSON() ([]byte, error) {
	if e == nil {
		return []byte("null"), nil
	}
	type canonical struct {
		Op     Op       `json:"op"`
		Args   []*Expr  `json:"args,omitempty"`
		Values []string `json:"values,omitempty"`
		Ref    string   `json:"id,omitempty"`
	}
	return json.Marshal(canonical{
		Op:     e.Op,
		Args:   e.Args,
		Values: e.Values,
		Ref:    e.Ref,
	})
}

// UnmarshalJSON decodes and validates Expr from a JSON AST object or a DSL string.
func (e *Expr) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return NewRefusal(RefusalInvalidDSL, "null predicate expression")
	}
	var parsed *Expr
	var err error
	if trimmed[0] == '"' {
		var s string
		if uerr := json.Unmarshal(trimmed, &s); uerr != nil {
			return NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid DSL string: %v", uerr))
		}
		parsed, err = Parse(s)
	} else {
		parsed, err = ParseJSON(trimmed)
	}
	if err != nil {
		return err
	}
	*e = *parsed
	return nil
}

// String formats Expr as a canonical concise function-call DSL expression.
func (e *Expr) String() string {
	if e == nil {
		return ""
	}
	switch e.Op {
	case OpAll, OpAny, OpNot:
		parts := make([]string, 0, len(e.Args))
		for _, child := range e.Args {
			parts = append(parts, child.String())
		}
		return fmt.Sprintf("%s(%s)", e.Op, strings.Join(parts, ", "))
	case OpRef:
		return fmt.Sprintf("%s(%s)", e.Op, strconv.Quote(e.Ref))
	default:
		parts := make([]string, 0, len(e.Values))
		for _, v := range e.Values {
			parts = append(parts, strconv.Quote(v))
		}
		return fmt.Sprintf("%s(%s)", e.Op, strings.Join(parts, ", "))
	}
}

// Clone returns a deep copy of Expr preserving precompiled matchers.
func (e *Expr) Clone() *Expr {
	if e == nil {
		return nil
	}
	cp := &Expr{
		Op:            e.Op,
		Values:        append([]string(nil), e.Values...),
		Ref:           e.Ref,
		ResolvedRefID: e.ResolvedRefID,
		regexps:       append([]*regexp.Regexp(nil), e.regexps...),
		prefixes:      append([]netip.Prefix(nil), e.prefixes...),
	}
	if len(e.Args) > 0 {
		cp.Args = make([]*Expr, len(e.Args))
		for i, child := range e.Args {
			cp.Args[i] = child.Clone()
		}
	}
	return cp
}

// ReferencedIDs returns sorted deduplicated catalog IDs referenced by ref(...) nodes.
func (e *Expr) ReferencedIDs() []string {
	seen := map[string]struct{}{}
	var walk func(*Expr)
	walk = func(n *Expr) {
		if n == nil {
			return
		}
		if n.Op == OpRef && n.Ref != "" {
			seen[n.Ref] = struct{}{}
		}
		for _, c := range n.Args {
			walk(c)
		}
	}
	walk(e)
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// TunnelRefs returns deduplicated tunnel identifiers referenced by inTunnel(...) nodes.
func (e *Expr) TunnelRefs() []string {
	var out []string
	var walk func(*Expr)
	walk = func(n *Expr) {
		if n == nil {
			return
		}
		if n.Op == OpInTunnel {
			for _, v := range n.Values {
				if !slices.Contains(out, v) {
					out = append(out, v)
				}
			}
		}
		for _, c := range n.Args {
			walk(c)
		}
	}
	walk(e)
	return out
}

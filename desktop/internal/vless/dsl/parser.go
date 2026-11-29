package dsl

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	// MaxParseDepth caps AST nesting depth to prevent pathological recursion.
	MaxParseDepth = 64
	// MaxResolveDepth caps catalog ref expansion depth.
	MaxResolveDepth = 32
	// MaxResolvedNodes caps total expanded AST nodes to prevent exponential DAG expansion (billion-laughs DoS).
	MaxResolvedNodes = 4096
)

var catalogIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidCatalogID reports whether id is a valid catalog/rule identifier.
func ValidCatalogID(id string) bool {
	return catalogIDRE.MatchString(id)
}

// Parse parses a predicate DSL expression (function-call string or JSON AST object).
func Parse(input string) (*Expr, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, NewRefusal(RefusalInvalidDSL, "predicate expression is empty")
	}
	if strings.HasPrefix(trimmed, "{") {
		return ParseJSON([]byte(trimmed))
	}
	tokens, err := tokenize(trimmed)
	if err != nil {
		return nil, err
	}
	p := &parser{tokens: tokens}
	expr, err := p.parseExpr(0)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.tokens) {
		tok := p.tokens[p.pos]
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unexpected trailing token %q at offset %d", tok.val, tok.pos))
	}
	return expr, nil
}

func canonicalOp(name string) (Op, bool) {
	switch name {
	case "satisfiesAll", "all":
		return OpAll, true
	case "satisfiesAny", "any":
		return OpAny, true
	case "not":
		return OpNot, true
	case "hasSuffix", "suffix":
		return OpHasSuffix, true
	case "hasPrefix", "prefix":
		return OpHasPrefix, true
	case "labelPrefix":
		return OpLabelPrefix, true
	case "contains", "keyword":
		return OpContains, true
	case "equals", "domain":
		return OpEquals, true
	case "matches", "regex":
		return OpMatches, true
	case "inCIDR", "cidr":
		return OpInCIDR, true
	case "inTunnel":
		return OpInTunnel, true
	case "ref":
		return OpRef, true
	default:
		return "", false
	}
}

func optionalTargetIdent(op Op) string {
	switch op {
	case OpHasSuffix, OpHasPrefix, OpLabelPrefix, OpContains, OpEquals, OpMatches:
		return "host"
	case OpInCIDR:
		return "ip"
	case OpInTunnel:
		return "tunnel"
	default:
		return ""
	}
}

type tokenKind int

const (
	tokIdent tokenKind = iota
	tokString
	tokLParen
	tokRParen
	tokComma
)

type token struct {
	kind tokenKind
	val  string
	pos  int
}

func tokenize(src string) ([]token, error) {
	var tokens []token
	for i := 0; i < len(src); {
		ch := src[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			i++
			continue
		}
		if ch < 0x20 || ch == 0x7f {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("control character at offset %d", i))
		}
		switch ch {
		case '(':
			tokens = append(tokens, token{kind: tokLParen, val: "(", pos: i})
			i++
		case ')':
			tokens = append(tokens, token{kind: tokRParen, val: ")", pos: i})
			i++
		case ',':
			tokens = append(tokens, token{kind: tokComma, val: ",", pos: i})
			i++
		case '"', '\'':
			quote := ch
			start := i
			i++
			var b strings.Builder
			closed := false
			for i < len(src) {
				c := src[i]
				if c == '\\' {
					i++
					if i >= len(src) {
						return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unterminated escape sequence at offset %d", start))
					}
					esc := src[i]
					if quote == '\'' {
						// Single-quoted strings are regex-friendly raw literals: only \' and \\ unescape,
						// while regex escapes such as \. or \d are preserved literally.
						if esc == '\'' || esc == '\\' {
							b.WriteByte(esc)
						} else {
							b.WriteByte('\\')
							b.WriteByte(esc)
						}
						i++
						continue
					}
					switch esc {
					case '\\', '"', '\'', '/':
						b.WriteByte(esc)
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case 'u':
						if i+4 >= len(src) {
							return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("incomplete \\u escape at offset %d", i-1))
						}
						code, err := strconv.ParseUint(src[i+1:i+5], 16, 32)
						if err != nil {
							return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid \\u escape at offset %d", i-1))
						}
						b.WriteRune(rune(code))
						i += 5
						continue
					default:
						return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unsupported escape \\%c at offset %d", esc, i-1))
					}
					i++
					continue
				}
				if c == quote {
					closed = true
					i++
					break
				}
				if c < 0x20 || c == 0x7f {
					return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unescaped control character in string at offset %d", i))
				}
				b.WriteByte(c)
				i++
			}
			if !closed {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unterminated string literal starting at offset %d", start))
			}
			tokens = append(tokens, token{kind: tokString, val: b.String(), pos: start})
		default:
			if isIdentStart(ch) {
				start := i
				i++
				for i < len(src) && isIdentPart(src[i]) {
					i++
				}
				tokens = append(tokens, token{kind: tokIdent, val: src[start:i], pos: start})
			} else {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unexpected character %q at offset %d", ch, i))
			}
		}
	}
	if len(tokens) == 0 {
		return nil, NewRefusal(RefusalInvalidDSL, "predicate expression is empty")
	}
	return tokens, nil
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

type parser struct {
	tokens []token
	pos    int
}

func (p *parser) peek() (token, bool) {
	if p.pos >= len(p.tokens) {
		return token{}, false
	}
	return p.tokens[p.pos], true
}

func (p *parser) next() (token, bool) {
	if p.pos >= len(p.tokens) {
		return token{}, false
	}
	tok := p.tokens[p.pos]
	p.pos++
	return tok, true
}

func (p *parser) parseExpr(depth int) (*Expr, error) {
	if depth > MaxParseDepth {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("expression exceeds max nesting depth %d", MaxParseDepth))
	}
	fnTok, ok := p.next()
	if !ok {
		return nil, NewRefusal(RefusalInvalidDSL, "unexpected end of expression")
	}
	if fnTok.kind != tokIdent {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("expected function name at offset %d, got %q", fnTok.pos, fnTok.val))
	}
	op, known := canonicalOp(fnTok.val)
	if !known {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unknown DSL function %q at offset %d", fnTok.val, fnTok.pos))
	}
	lparen, ok := p.next()
	if !ok || lparen.kind != tokLParen {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("expected '(' after %q at offset %d", fnTok.val, fnTok.pos))
	}

	switch op {
	case OpAll, OpAny, OpNot:
		var children []*Expr
		if tok, ok := p.peek(); ok && tok.kind == tokRParen {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s requires at least 1 argument", fnTok.val))
		}
		for {
			child, err := p.parseExpr(depth + 1)
			if err != nil {
				return nil, err
			}
			children = append(children, child)
			sep, ok := p.next()
			if !ok {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unclosed '(' for %s", fnTok.val))
			}
			if sep.kind == tokRParen {
				break
			}
			if sep.kind != tokComma {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("expected ',' or ')' in %s at offset %d", fnTok.val, sep.pos))
			}
		}
		return buildCombinator(op, children)

	case OpRef:
		vals, err := p.parseStringArgs(fnTok.val, "")
		if err != nil {
			return nil, err
		}
		return buildRef(vals)

	default:
		vals, err := p.parseStringArgs(fnTok.val, optionalTargetIdent(op))
		if err != nil {
			return nil, err
		}
		return buildValuePredicate(op, vals)
	}
}

func (p *parser) parseStringArgs(fnName, allowedTarget string) ([]string, error) {
	if tok, ok := p.peek(); ok && tok.kind == tokRParen {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s requires at least 1 argument", fnName))
	}
	var values []string
	argIndex := 0
	for {
		tok, ok := p.next()
		if !ok {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unclosed '(' for %s", fnName))
		}
		if tok.kind == tokIdent && argIndex == 0 && allowedTarget != "" && tok.val == allowedTarget {
			// Optional leading target identifier (e.g. hasSuffix(host, ".com"))
			sep, ok := p.next()
			if !ok {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unclosed '(' for %s", fnName))
			}
			if sep.kind != tokComma {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s(%s, ...) requires at least one string argument after %s", fnName, allowedTarget, allowedTarget))
			}
			argIndex++
			continue
		}
		if tok.kind != tokString {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s expects string literal arguments at offset %d, got %q", fnName, tok.pos, tok.val))
		}
		values = append(values, tok.val)
		argIndex++

		sep, ok := p.next()
		if !ok {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unclosed '(' for %s", fnName))
		}
		if sep.kind == tokRParen {
			break
		}
		if sep.kind != tokComma {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("expected ',' or ')' in %s at offset %d", fnName, sep.pos))
		}
	}
	return values, nil
}

func buildCombinator(op Op, children []*Expr) (*Expr, error) {
	switch op {
	case OpAll, OpAny:
		if len(children) == 0 {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s requires at least 1 child expression", op))
		}
		return &Expr{Op: op, Args: children}, nil
	case OpNot:
		if len(children) != 1 {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("not requires exactly 1 child expression, got %d", len(children)))
		}
		return &Expr{Op: OpNot, Args: children}, nil
	default:
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unsupported combinator %q", op))
	}
}

func buildRef(values []string) (*Expr, error) {
	if len(values) != 1 {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("ref requires exactly 1 catalog ID argument, got %d", len(values)))
	}
	id := strings.TrimSpace(values[0])
	if id != values[0] || !ValidCatalogID(id) {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid catalog ref ID %q", values[0]))
	}
	return &Expr{Op: OpRef, Ref: id}, nil
}

func buildValuePredicate(op Op, rawValues []string) (*Expr, error) {
	if len(rawValues) == 0 {
		return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s requires at least 1 argument", op))
	}
	expr := &Expr{Op: op}
	seen := make(map[string]struct{}, len(rawValues))
	for _, raw := range rawValues {
		if raw == "" {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s does not accept empty string arguments", op))
		}
		if strings.ContainsFunc(raw, unicode.IsControl) {
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("%s argument %q contains control characters", op, raw))
		}
		var norm string
		switch op {
		case OpHasSuffix:
			if strings.ContainsFunc(raw, unicode.IsSpace) {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("hasSuffix argument %q must not contain whitespace", raw))
			}
			norm = normalizeSuffixValue(raw)
			if norm == "" || norm == "." {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid domain suffix %q", raw))
			}
		case OpHasPrefix:
			if strings.ContainsFunc(raw, unicode.IsSpace) {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("hasPrefix argument %q must not contain whitespace", raw))
			}
			norm = strings.ToLower(raw)
		case OpLabelPrefix:
			if strings.ContainsFunc(raw, unicode.IsSpace) {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("labelPrefix argument %q must not contain whitespace", raw))
			}
			if strings.Contains(raw, ".") {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("labelPrefix argument %q must not contain '.' (labels are dot-separated)", raw))
			}
			norm = strings.ToLower(raw)
		case OpContains:
			if strings.ContainsFunc(raw, unicode.IsSpace) {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("contains argument %q must not contain whitespace", raw))
			}
			norm = strings.ToLower(raw)
		case OpEquals:
			if strings.ContainsFunc(raw, unicode.IsSpace) {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("equals argument %q must not contain whitespace", raw))
			}
			norm = strings.TrimSuffix(strings.ToLower(raw), ".")
			if norm == "" || strings.HasPrefix(norm, ".") || strings.HasSuffix(norm, ".") || strings.Contains(norm, "..") {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid exact domain %q", raw))
			}
		case OpMatches:
			re, err := regexp.Compile(raw)
			if err != nil {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid regex %q: %v", raw, err))
			}
			norm = raw
			if _, dup := seen[norm]; !dup {
				expr.regexps = append(expr.regexps, re)
			}
		case OpInCIDR:
			if strings.ContainsFunc(raw, unicode.IsSpace) {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("inCIDR argument %q must not contain whitespace", raw))
			}
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("invalid CIDR %q: %v", raw, err))
			}
			masked := pfx.Masked()
			norm = masked.String()
			if _, dup := seen[norm]; !dup {
				expr.prefixes = append(expr.prefixes, masked)
			}
		case OpInTunnel:
			if strings.ContainsFunc(raw, unicode.IsSpace) {
				return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("inTunnel argument %q must not contain whitespace", raw))
			}
			norm = strings.ToLower(raw)
		default:
			return nil, NewRefusal(RefusalInvalidDSL, fmt.Sprintf("unsupported predicate %q", op))
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		expr.Values = append(expr.Values, norm)
	}
	if op == OpLabelPrefix {
		// Precompile the exact labelPrefix RE2 for parity testing and compilation.
		expr.regexps = []*regexp.Regexp{regexp.MustCompile(labelPrefixRegex(expr.Values))}
	}
	return expr, nil
}

func normalizeSuffixValue(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasSuffix(v, ".") && v != "." {
		v = strings.TrimSuffix(v, ".")
	}
	if v == "" || v == "." || strings.HasSuffix(v, ".") || strings.Contains(v, "..") {
		return ""
	}
	switch v {
	case ".рф", "рф":
		return ".xn--p1ai"
	}
	return v
}

func labelPrefixRegex(prefixes []string) string {
	quoted := make([]string, len(prefixes))
	for i, p := range prefixes {
		quoted[i] = regexp.QuoteMeta(p)
	}
	return `(^|\.)(` + strings.Join(quoted, "|") + `)[^.]*`
}

// NormalizeHost lowercases and strips any trailing root dot.
func NormalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// MatchTunnelRule reports whether any active tunnel identifier matches any pattern.
// Semantics match desktop/internal/core/failclosed.MatchTunnelRule exactly.
func MatchTunnelRule(patterns []string, activeIdents ...string) bool {
	if len(patterns) == 0 {
		return false
	}
	normActive := make([]string, 0, len(activeIdents))
	for _, a := range activeIdents {
		v := strings.ToLower(strings.TrimSpace(a))
		if v != "" && !slices.Contains(normActive, v) {
			normActive = append(normActive, v)
		}
	}
	if len(normActive) == 0 {
		return false
	}
	for _, rawPat := range patterns {
		pat := strings.ToLower(strings.TrimSpace(rawPat))
		if pat == "" {
			continue
		}
		patDash := strings.ReplaceAll(pat, "/", "-")
		for _, act := range normActive {
			actDash := strings.ReplaceAll(act, "/", "-")
			if act == pat || actDash == patDash ||
				strings.HasPrefix(act, pat+"-") || strings.HasPrefix(act, pat+"/") ||
				strings.HasPrefix(actDash, patDash+"-") {
				return true
			}
		}
	}
	return false
}

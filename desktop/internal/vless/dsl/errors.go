package dsl

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// RefusalInvalidDSL indicates a syntax error, unknown operator, invalid
	// argument, malformed regex/CIDR, or unsupported open construct.
	RefusalInvalidDSL = "refusal_invalid_dsl"
	// RefusalUnknownRef indicates a ref("<id>") pointing to an undefined catalog entry.
	RefusalUnknownRef = "refusal_unknown_ref"
	// RefusalCycleDetected indicates a direct or indirect cyclic catalog reference.
	RefusalCycleDetected = "refusal_cycle_detected"
	// RefusalUnknownTunnel indicates an inTunnel(...) or allowed_tunnels reference
	// to a tunnel server/profile not configured in config.json.
	RefusalUnknownTunnel = "refusal_unknown_tunnel"
)

// RefusalError carries a deterministic SPEC-007 refusal code alongside context.
type RefusalError struct {
	Code    string `json:"refusal_code"`
	Message string `json:"message"`
	Path    string `json:"path,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

func (e *RefusalError) Error() string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(e.Code)
	if e.Path != "" {
		b.WriteString(" (")
		b.WriteString(e.Path)
		b.WriteString(")")
	}
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if e.Detail != "" {
		b.WriteString(" [")
		b.WriteString(e.Detail)
		b.WriteString("]")
	}
	return b.String()
}

// NewRefusal constructs a deterministic RefusalError.
func NewRefusal(code, message string) *RefusalError {
	return &RefusalError{Code: code, Message: message}
}

// WithPath attaches a config/field path to a refusal error without losing its code.
func WithPath(err error, path string) error {
	if err == nil {
		return nil
	}
	var ref *RefusalError
	if errors.As(err, &ref) {
		cp := *ref
		if cp.Path == "" {
			cp.Path = path
		} else if path != "" && cp.Path != path {
			cp.Path = path + "." + cp.Path
		}
		return &cp
	}
	return fmt.Errorf("%s: %w", path, err)
}

// RefusalCode extracts the deterministic refusal code from err, if any.
func RefusalCode(err error) (string, bool) {
	var ref *RefusalError
	if errors.As(err, &ref) && ref != nil && ref.Code != "" {
		return ref.Code, true
	}
	return "", false
}

// IsRefusal reports whether err carries the specified refusal code.
func IsRefusal(err error, code string) bool {
	got, ok := RefusalCode(err)
	return ok && got == code
}

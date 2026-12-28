package policydoc

import (
	"encoding/json/v2"
	"net/netip"
	"slices"
	"strings"
)

// Everyone reports whether s surely names a caller without credentials.
func (s Statement) Everyone() bool {
	return slices.Contains(s.Principal.AWS, "*") || s.NotPrincipal.Present && !slices.Contains(s.NotPrincipal.AWS, "*")
}

// Keys returns the condition keys of operator op, with their values.
func (c Condition) Keys(op string) map[string]ConditionValues {
	var keys map[string]ConditionValues
	if err := json.Unmarshal(c[op], &keys); err != nil {
		panic(err) // Parse has read it
	}
	return keys
}

// fixedKeys are the condition keys that make a policy non-public when they
// have fixed values, from "The meaning of public" in the S3 user guide. The
// aws:Principal keys are its "AWS principal, user, role, or service principal".
var fixedKeys = map[string]bool{
	"aws:sourcearn": true, "aws:sourcevpc": true, "aws:sourcevpce": true, "aws:sourceowner": true, "aws:sourceaccount": true,
	"aws:userid": true, "s3:dataaccesspointarn": true, "s3:dataaccesspointaccount": true,
	"aws:principalarn": true, "aws:principalaccount": true, "aws:principalorgid": true, "aws:principalorgpaths": true,
}

// Narrowed reports whether c surely keeps out a request from just anyone, by
// the rule S3 itself uses: a fixed value for one of fixedKeys, or addresses in
// ranges that are not too wide. Any other condition can be met by anyone, or
// is not known to stop them.
func (c Condition) Narrowed() bool {
	for op := range c {
		var fixed func(string) bool
		counts := func(key string) bool { return fixedKeys[key] }
		switch strings.TrimPrefix(op, "ForAnyValue:") { // not ForAllValues or ...IfExists: they hold when the key is missing
		case "StringEquals", "StringEqualsIgnoreCase", "StringLike", "ArnEquals", "ArnLike":
			fixed = func(v string) bool { return v != "" && !strings.ContainsAny(v, "*?") && !strings.Contains(v, "${") }
		case "IpAddress":
			fixed = narrowRange
			counts = func(key string) bool { return key == "aws:sourceip" }
		default:
			continue
		}
		for key, values := range c.Keys(op) {
			if counts(strings.ToLower(key)) && len(values) > 0 && !slices.ContainsFunc(values, func(v any) bool { s, ok := v.(string); return !ok || !fixed(s) }) {
				return true
			}
		}
	}
	return false
}

// narrowRange reports an address, or a range no wider than S3 accepts as
// non-public: /8 for IPv4 and /32 for IPv6.
func narrowRange(v string) bool {
	if a, err := netip.ParseAddr(v); err == nil {
		return a.IsValid()
	}
	p, err := netip.ParsePrefix(v)
	switch {
	case err != nil || p.Addr().Is4In6(): // its bits don't count as IPv4's
		return false
	case p.Addr().Is4():
		return p.Bits() >= 8
	}
	return p.Bits() >= 32
}

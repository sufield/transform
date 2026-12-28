package s3

import (
	"encoding/json/v2"
	"net/netip"
	"slices"
	"strings"

	"github.com/sufield/transform/internal/policydoc"
)

// What each field stands for: any one of its actions is enough.
var (
	readActions = []string{"s3:GetObject", "s3:GetObjectVersion"}
	listActions = []string{"s3:ListBucket", "s3:ListBucketVersions"}
)

// asText turns a pattern into text for Glob: its * is matched only by a *.
var asText = strings.NewReplacer("*", policydoc.AnyRun, "?", "\x04")

// publicStatements returns the names of the statements that let anyone on the
// internet do one of actions to the bucket: to its objects, or to the bucket
// itself. What can't be decided counts as open, so a gap never reads as safe.
func publicStatements(doc policydoc.Document, bucketARN string, actions []string, objects bool) []string {
	var out []string
	for i, s := range doc.Statement {
		if s.Effect != policydoc.Allow || !includesAnyone(s) || narrowed(s.Condition) {
			continue
		}
		reached := reach(s, bucketARN, objects)
		if slices.ContainsFunc(actions, func(action string) bool {
			_, ok := s.Allows(action)
			return ok && slices.ContainsFunc(reached, func(r string) bool { return !denied(doc, action, r) })
		}) {
			out = append(out, policydoc.StatementID(s, i))
		}
	}
	return out
}

// includesAnyone reports whether s applies to a request without credentials.
// Everyone except a named few includes it.
func includesAnyone(s policydoc.Statement) bool {
	return slices.Contains(s.Principal.AWS, "*") || s.NotPrincipal.Present
}

// reach returns what of the bucket s applies to, as text for Glob: the bucket's
// ARN, or a run of its objects. All its objects are always the same text.
func reach(s policydoc.Statement, bucketARN string, objects bool) []string {
	everything := bucketARN
	if objects {
		everything += "/" + policydoc.AnyRun
	}
	if len(s.NotResource) > 0 {
		if slices.ContainsFunc(s.NotResource, func(p string) bool { return policydoc.Glob(p, everything) }) { // never one with a variable: see denied
			return nil
		}
		return []string{everything}
	}
	var out []string
	for _, p := range s.Resource {
		if s.Variables {
			p = policydoc.Variable.ReplaceAllString(p, "*") // it could have any value
		}
		switch {
		case policydoc.Glob(p, everything):
			out = append(out, everything)
		case objects && startsIn(p, bucketARN+"/"):
			out = append(out, asText.Replace(p))
		}
	}
	return out
}

// startsIn reports whether pattern p matches some text that begins with prefix.
func startsIn(p, prefix string) bool {
	for i := range p {
		if policydoc.Glob(p[:i], prefix) || p[i] == '*' && policydoc.Glob(p[:i+1], prefix) {
			return true
		}
	}
	return false
}

// denied reports whether a statement surely stops anyone from doing action to
// all of what resource stands for. A Deny with a Condition or a NotResource
// leaves something open, or may, so it doesn't count. A Resource with a variable
// has no sure value; it never matches, because resource has no "${" then.
func denied(doc policydoc.Document, action, resource string) bool {
	return slices.ContainsFunc(doc.Statement, func(s policydoc.Statement) bool {
		everyone := slices.Contains(s.Principal.AWS, "*") || s.NotPrincipal.Present && !slices.Contains(s.NotPrincipal.AWS, "*")
		_, covers := s.Allows(action)
		return s.Effect == policydoc.Deny && everyone && covers && len(s.Condition) == 0 &&
			slices.ContainsFunc(s.Resource, func(p string) bool { return policydoc.Glob(p, resource) })
	})
}

// fixedKeys are the condition keys that make a policy non-public when they
// have fixed values, from "The meaning of public" in the S3 user guide. The
// aws:Principal keys are its "AWS principal, user, role, or service principal".
var fixedKeys = map[string]bool{
	"aws:sourcearn": true, "aws:sourcevpc": true, "aws:sourcevpce": true, "aws:sourceowner": true, "aws:sourceaccount": true,
	"aws:userid": true, "s3:dataaccesspointarn": true, "s3:dataaccesspointaccount": true,
	"aws:principalarn": true, "aws:principalaccount": true, "aws:principalorgid": true, "aws:principalorgpaths": true,
}

// narrowed reports whether c surely keeps out a request from just anyone, by
// the rule S3 itself uses: a fixed value for one of fixedKeys, or addresses in
// ranges that are not too wide. Any other condition can be met by anyone, or
// is not known to stop them.
func narrowed(c policydoc.Condition) bool {
	for op, raw := range c {
		var keys map[string]policydoc.ConditionValues
		if err := json.Unmarshal(raw, &keys); err != nil {
			panic(err) // Parse has read it
		}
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
		for key, values := range keys {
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

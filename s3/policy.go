package s3

import (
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
		if s.Effect != policydoc.Allow || !includesAnyone(s) || s.Condition.Narrowed() {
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
		_, covers := s.Allows(action)
		return s.Effect == policydoc.Deny && s.Everyone() && covers && len(s.Condition) == 0 &&
			slices.ContainsFunc(s.Resource, func(p string) bool { return policydoc.Glob(p, resource) })
	})
}

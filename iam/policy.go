package iam

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sufield/transform"
	"github.com/sufield/transform/internal/policydoc"
)

// The parts of a policy document, as policydoc reads them.
type (
	strs            = policydoc.Strings
	condition       = policydoc.Condition
	conditionValues = policydoc.ConditionValues
	effect          = policydoc.Effect
	statement       = policydoc.Statement
	document        = policydoc.Document
)

const (
	effectAllow = policydoc.Allow
	effectDeny  = policydoc.Deny
	anyRun      = policydoc.AnyRun
)

// glob matches * and ?.
var glob = policydoc.Glob

// parseDocument reads a policy document as captured, as an identity policy or
// (trust) as a role's trust policy. label names the policy.
func parseDocument(label, text string, trust bool) (document, transform.Violations) {
	kind := policydoc.Identity
	if trust {
		kind = policydoc.Trust
	}
	return policydoc.Parse(label, text, kind)
}

// policy is one policy document as it applies to a principal.
type policy struct {
	Source string // managed policy ARN, or "inline:<owner ARN>:<policy name>"
	Doc    document
	list   string // the output list it belongs in: attached_policies, inline_policies or group_policies
	id     string // how that list names it: the ARN of an attached policy, else the policy name
	group  string // group_policies: the group's ARN
}

// statementOut is a statement as the snapshot carries it: whole, with a
// field left out when the policy does not have it.
type statementOut struct {
	Sid         string    `json:"Sid,omitempty"`
	Effect      effect    `json:"Effect"`
	Action      strs      `json:"Action,omitzero"`
	NotAction   strs      `json:"NotAction,omitempty"`
	Resource    strs      `json:"Resource,omitzero"`
	NotResource strs      `json:"NotResource,omitempty"`
	Condition   condition `json:"Condition,omitempty"`
}

// policyLists is identity.policies: has_admin_access, left out if the snapshot
// can't tell, so that Stave reports the control as undecided, and every statement
// that applies to p. All three lists are always there: capture fails on a
// refused call, so a NULL list in the snapshot means the principal has none.
// It does not write has_inline_policies, which would start another control.
func policyLists(p principal, admin certainty) map[string]any {
	lists := map[string][]map[string]any{"attached_policies": {}, "inline_policies": {}, "group_policies": {}}
	sorted := slices.Clone(p.policies)
	slices.SortStableFunc(sorted, func(a, b policy) int {
		return cmp.Or(strings.Compare(a.group, b.group), strings.Compare(a.id, b.id))
	})
	for _, pol := range sorted {
		stmts := make([]statementOut, 0, len(pol.Doc.Statement))
		for _, s := range pol.Doc.Statement {
			stmts = append(stmts, statementOut{Sid: s.Sid, Effect: s.Effect, Action: s.Action, NotAction: s.NotAction,
				Resource: s.Resource, NotResource: s.NotResource, Condition: s.Condition})
		}
		entry := map[string]any{"name": pol.id, "statements": stmts}
		switch pol.list {
		case "attached_policies":
			entry = map[string]any{"arn": pol.id, "statements": stmts}
		case "group_policies":
			entry["group"] = pol.group
		}
		lists[pol.list] = append(lists[pol.list], entry)
	}
	out := map[string]any{}
	if admin != maybeAdmin {
		out["has_admin_access"] = admin == fullAdmin
	}
	for name, l := range lists {
		out[name] = l
	}
	return out
}

// readVariables returns a Resource pattern of s for glob, its variables
// replaced as AWS does for p. A variable whose value the snapshot can't tell
// becomes a *, and is in unknown as "Resource:${...}". It is false when a
// variable has no value: such a pattern matches nothing. For a group or
// a new user, the user's name is unknown.
func readVariables(s statement, p principal, pattern string) (read string, unknown []string, ok bool) {
	if !s.Variables || !strings.Contains(pattern, "${") {
		return pattern, nil, true
	}
	ok = true
	read = policydoc.Variable.ReplaceAllStringFunc(pattern, func(v string) string {
		m := policydoc.Variable.FindStringSubmatch(v)
		name, value, hasDefault := strings.ToLower(m[1]), m[2], strings.HasSuffix(v, "'}")
		switch {
		case name == "*" || name == "?" || name == "$":
			return policydoc.Plain.Replace(name)
		case name == "aws:username" && p.kind == "user" && p.name != "":
			return policydoc.Plain.Replace(p.name)
		case name == "aws:username" && p.kind == "role" && !strings.ContainsAny(value, "*?"): // AWS doesn't say if those are wildcards in a default
			ok = ok && hasDefault
			return value
		}
		unknown = append(unknown, "Resource:"+v)
		return "*"
	})
	return read, unknown, ok
}

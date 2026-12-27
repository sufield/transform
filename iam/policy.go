package iam

import (
	"cmp"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// strs is an IAM policy element that may be one string or a list.
type strs []string

func (s *strs) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*s = strs{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

type statement struct {
	Sid          string                     `json:"Sid"`
	Effect       string                     `json:"Effect"`
	Action       strs                       `json:"Action"`
	NotAction    strs                       `json:"NotAction"`
	Resource     strs                       `json:"Resource"`
	NotResource  strs                       `json:"NotResource"`
	Condition    map[string]json.RawMessage `json:"Condition"`
	Principal    json.RawMessage            `json:"Principal"`
	NotPrincipal json.RawMessage            `json:"NotPrincipal"`
}

// awsPrincipals returns the AWS principals a trust statement names;
// Principal "*" counts as ["*"].
func (s statement) awsPrincipals() []string {
	var star string
	if json.Unmarshal(s.Principal, &star) == nil {
		return []string{star}
	}
	var p struct {
		AWS strs `json:"AWS"`
	}
	if json.Unmarshal(s.Principal, &p) != nil {
		return nil
	}
	return p.AWS
}

// services returns the service principals a trust statement names.
func (s statement) services() []string {
	var p struct {
		Service strs `json:"Service"`
	}
	if json.Unmarshal(s.Principal, &p) != nil {
		return nil
	}
	return p.Service
}

type document struct {
	Statement []statement `json:"Statement"`
	text      string      // the whole policy as captured, decoded: see decodeDocument
}

// UnmarshalJSON accepts a Statement that is a single object as well as a list.
func (d *document) UnmarshalJSON(b []byte) error {
	var raw struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if len(raw.Statement) == 0 || string(raw.Statement) == "null" {
		return nil // a policy with no statements grants nothing
	}
	if raw.Statement[0] == '{' {
		var one statement
		if err := json.Unmarshal(raw.Statement, &one); err != nil {
			return err
		}
		d.Statement = []statement{one}
		return nil
	}
	return json.Unmarshal(raw.Statement, &d.Statement)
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
	Sid         string                     `json:"Sid,omitempty"`
	Effect      string                     `json:"Effect"`
	Action      strs                       `json:"Action,omitempty"`
	NotAction   strs                       `json:"NotAction,omitempty"`
	Resource    strs                       `json:"Resource,omitempty"`
	NotResource strs                       `json:"NotResource,omitempty"`
	Condition   map[string]json.RawMessage `json:"Condition,omitempty"`
}

// policyLists is identity.policies: has_admin_access and every statement
// that applies to p. All three lists are always there: capture fails on a
// refused call, so a NULL list in the snapshot means the principal has none.
// It does not write has_inline_policies, which would start another control.
func policyLists(p principal, admin bool) map[string]any {
	lists := map[string][]map[string]any{"attached_policies": {}, "inline_policies": {}, "group_policies": {}}
	sorted := slices.Clone(p.policies)
	slices.SortStableFunc(sorted, func(a, b policy) int {
		return cmp.Or(strings.Compare(a.group, b.group), strings.Compare(a.id, b.id))
	})
	for _, pol := range sorted {
		stmts := make([]statementOut, 0, len(pol.Doc.Statement))
		for _, s := range pol.Doc.Statement {
			effect := "Deny"
			if strings.EqualFold(s.Effect, "Allow") {
				effect = "Allow"
			}
			stmts = append(stmts, statementOut{Sid: s.Sid, Effect: effect, Action: s.Action, NotAction: s.NotAction,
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
	out := map[string]any{"has_admin_access": admin}
	for name, l := range lists {
		out[name] = l
	}
	return out
}

// statementID names a statement for evidence: its Sid, else its position.
func statementID(st statement, i int) string {
	if st.Sid != "" {
		return st.Sid
	}
	return "#" + strconv.Itoa(i)
}

// actionMatches compares an IAM action pattern (with * and ?) to an action.
// Actions are case-insensitive.
func actionMatches(pattern, action string) bool {
	return glob(strings.ToLower(pattern), strings.ToLower(action))
}

// glob matches * (any run, including empty) and ? (one character).
func glob(p, s string) bool {
	star, mark := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(p) && (p[i] == '?' || p[i] == s[j]):
			i++
			j++
		case i < len(p) && p[i] == '*':
			star, mark = i, j
			i++
		case star >= 0:
			i = star + 1
			mark++
			j = mark
		default:
			return false
		}
	}
	for i < len(p) && p[i] == '*' {
		i++
	}
	return i == len(p)
}

// decodeDocument returns a policy document as captured in plain JSON. IAM
// APIs return documents URL-encoded (GetAccountAuthorizationDetails,
// GetPolicyVersion); Steampipe decodes them. Normalizing is the transform's
// job, so both forms are accepted here and nowhere else.
func decodeDocument(text string) (string, error) {
	if strings.HasPrefix(strings.TrimSpace(text), "%") {
		return url.QueryUnescape(text)
	}
	return text, nil
}

// parseDocument reads a policy document as captured, in either form.
func parseDocument(text string) (document, error) {
	var d document
	text, err := decodeDocument(text)
	if err != nil {
		return d, err
	}
	d.text = text
	return d, json.Unmarshal([]byte(text), &d)
}

// checkStatements applies the spec's statement rules to one document, as
// identity policy or (trust) as role trust policy, and reports each broken
// rule through fail with its code. label names the document.
func checkStatements(d document, trust bool, label string, fail func(code, format string, a ...any)) {
	empty := func(r json.RawMessage) bool { return len(r) == 0 || string(r) == "null" }
	for i, st := range d.Statement {
		id := statementID(st, i)
		if !strings.EqualFold(st.Effect, "Allow") && !strings.EqualFold(st.Effect, "Deny") {
			fail(codeStatementEffect, "%s statement %s: Effect %q is not Allow or Deny", label, id, st.Effect)
		}
		if len(st.Action) == 0 && len(st.NotAction) == 0 {
			fail(codeStatementNoAction, "%s statement %s: no Action or NotAction", label, id)
		}
		if trust {
			if empty(st.Principal) && empty(st.NotPrincipal) {
				fail(codeStatementNoPrincipal, "%s statement %s: no Principal or NotPrincipal", label, id)
			}
		} else if len(st.Resource) == 0 && len(st.NotResource) == 0 {
			fail(codeStatementNoResource, "%s statement %s: no Resource or NotResource", label, id)
		}
	}
}

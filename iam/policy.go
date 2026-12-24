package iam

import (
	"encoding/json"
	"net/url"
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

// parseDocument reads a policy document as captured. IAM APIs return
// documents URL-encoded (GetAccountAuthorizationDetails, GetPolicyVersion);
// Steampipe decodes them. Normalizing is the transform's job, so both forms
// are accepted here and nowhere else.
func parseDocument(text string) (document, error) {
	var d document
	if strings.HasPrefix(strings.TrimSpace(text), "%") {
		dec, err := url.QueryUnescape(text)
		if err != nil {
			return d, err
		}
		text = dec
	}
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

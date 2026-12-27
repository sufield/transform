package iam

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sufield/transform"
)

// oneOrMany reads one value or a list of them, each of one of the JSON kinds
// (a jsontext.Kind per character). The list is empty, never nil, for [].
func oneOrMany[T any](dec *jsontext.Decoder, kinds string) ([]T, error) {
	list, many := []T{}, dec.PeekKind() == '['
	if many {
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
	}
	for !many || dec.PeekKind() != ']' {
		if k := dec.PeekKind(); k != jsontext.KindInvalid && !strings.ContainsRune(kinds, rune(k)) {
			return nil, fmt.Errorf("%v is not allowed here", k)
		}
		var v T
		if err := json.UnmarshalDecode(dec, &v); err != nil {
			return nil, err
		}
		if list = append(list, v); !many {
			return list, nil
		}
	}
	_, err := dec.ReadToken()
	return list, err
}

// strs is an IAM policy element that may be one string or a list. It is nil
// when the policy does not have it, and empty for [].
type strs []string

func (s *strs) UnmarshalJSONFrom(dec *jsontext.Decoder) (err error) {
	*s, err = oneOrMany[string](dec, `"`)
	return err
}

// condition is operator -> key -> values: each operator's keys as captured.
type condition map[string]jsontext.Value

type conditionValues []any

func (c *conditionValues) UnmarshalJSONFrom(dec *jsontext.Decoder) (err error) {
	*c, err = oneOrMany[any](dec, `"tf0`)
	return err
}

func (c *condition) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	null := dec.PeekKind() == 'n'
	if err := json.UnmarshalDecode(dec, (*map[string]jsontext.Value)(c)); err != nil || null {
		return cmp.Or(err, errors.New("null is not allowed here"))
	}
	for _, op := range slices.Sorted(maps.Keys(*c)) {
		var keys map[string]conditionValues
		if err := json.Unmarshal((*c)[op], &keys); err != nil || keys == nil {
			return fmt.Errorf("%s is not key -> value: %w", op, cmp.Or(err, errors.New("null")))
		}
	}
	return nil
}

// principals is who a trust statement names; Principal "*" counts as AWS "*".
type principals struct {
	AWS, Service, Federated, CanonicalUser strs
	present                                bool // the statement has the key, if only as {}
}

func (p *principals) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	p.present = true
	switch dec.PeekKind() {
	case 'n':
		return errors.New("null is not allowed here")
	case '"':
		if err := json.UnmarshalDecode(dec, &p.AWS); err != nil || p.AWS[0] != "*" {
			return cmp.Or(err, errors.New(`neither "*" nor an object`))
		}
		return nil
	}
	type object principals // without this method
	return json.UnmarshalDecode(dec, (*object)(p))
}

// empty reports a list without principals, or no list at all.
func (p principals) empty() bool {
	lists := slices.DeleteFunc([]strs{p.AWS, p.Service, p.Federated, p.CanonicalUser}, func(l strs) bool { return l == nil })
	return len(lists) == 0 || slices.ContainsFunc(lists, func(l strs) bool { return len(l) == 0 })
}

// effect is effectAllow or effectDeny in every parsed document.
type effect string

const (
	effectAllow effect = "Allow"
	effectDeny  effect = "Deny"
)

type statement struct {
	Sid                     string
	Effect                  effect
	Action, NotAction       strs
	Resource, NotResource   strs
	Condition               condition
	Principal, NotPrincipal principals
	variables               bool // the policy's Version has variables: see readVariables
}

// idle reports an identity statement that applies to nothing, because its
// Action or Resource is an empty list.
func (s statement) idle() bool {
	return len(s.Action)+len(s.NotAction) == 0 || len(s.Resource)+len(s.NotResource) == 0
}

type statements []statement

func (s *statements) UnmarshalJSONFrom(dec *jsontext.Decoder) (err error) {
	*s, err = oneOrMany[statement](dec, "{")
	return err
}

// document is a policy that follows AWS's grammar: see parseDocument.
type document struct {
	Version, Id string
	Statement   statements
	text        string // the whole policy as captured, decoded: see decodeDocument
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

// anyRun in glob's text stands for any run of characters: only a * matches it.
const anyRun = "\x03"

// glob matches * (any run, including empty) and ? (one character).
func glob(p, s string) bool {
	star, mark := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(p) && (p[i] == '?' && s[j] != anyRun[0] || p[i] == s[j]):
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

// variable is ${name} or ${name, 'default'}.
var variable = regexp.MustCompile(`(?s)\$\{(.*?)(?:, *'([^']*)')?\}`)

// plain hides * and ? in text that is not a pattern, so that glob compares
// them as any other character. Both sides of a comparison need it.
var plain = strings.NewReplacer("*", "\x01", "?", "\x02")

// readVariables returns a Resource pattern of s for glob, its variables
// replaced as AWS does for p. A variable whose value the snapshot can't tell
// becomes a *, and is in unknown as "Resource:${...}". It is false when a
// variable has no value: such a pattern matches nothing.
func readVariables(s statement, p principal, pattern string) (read string, unknown []string, ok bool) {
	if !s.variables || !strings.Contains(pattern, "${") {
		return pattern, nil, true
	}
	ok = true
	read = variable.ReplaceAllStringFunc(pattern, func(v string) string {
		m := variable.FindStringSubmatch(v)
		name, value, hasDefault := strings.ToLower(m[1]), m[2], strings.HasSuffix(v, "'}")
		switch {
		case name == "*" || name == "?" || name == "$":
			return plain.Replace(name)
		case name == "aws:username" && p.kind == "user":
			return plain.Replace(p.name)
		case name == "aws:username" && !strings.ContainsAny(value, "*?"): // AWS doesn't say if those are wildcards in a default
			ok = ok && hasDefault
			return value
		}
		unknown = append(unknown, "Resource:"+v)
		return "*"
	})
	return read, unknown, ok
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

// parseDocument reads a policy document as captured, in either form: the only
// way to get one. It refuses what does not follow AWS's grammar, as an identity
// policy or (trust) as a role's trust policy, and returns each fault with its
// code. label names the policy.
func parseDocument(label, text string, trust bool) (document, transform.Violations) {
	var bad transform.Violations
	d := document{Version: "2008-10-17"} // what AWS assumes without one
	text, err := decodeDocument(text)
	if err == nil {
		err = json.Unmarshal([]byte(text), &d, json.RejectUnknownMembers(true))
	}
	if err != nil {
		bad.Add(codeDocumentInvalid, "%s: %v", label, err)
		return document{}, bad
	}
	d.text = text
	if d.Version != "2008-10-17" && d.Version != "2012-10-17" {
		bad.Add(codeDocumentInvalid, "%s: Version %q is not 2012-10-17 or 2008-10-17", label, d.Version)
	}
	if d.Statement == nil {
		bad.Add(codeDocumentInvalid, "%s: no Statement", label)
	}
	for i, st := range d.Statement {
		d.Statement[i].variables = d.Version == "2012-10-17"
		fail := func(code, format string, a ...any) {
			bad.Add(code, "%s statement %s: "+format, append([]any{label, statementID(st, i)}, a...)...)
		}
		one := func(key string, has, hasNot, emptyNot bool, none string) {
			switch {
			case !has && !hasNot:
				fail(none, "no %s or Not%s", key, key)
			case has && hasNot:
				fail(codeDocumentInvalid, "both %s and Not%s", key, key)
			case hasNot && emptyNot: // "nothing excluded" could mean everything: not guessed
				fail(codeDocumentInvalid, "empty Not%s", key)
			}
		}
		if st.Effect != effectAllow && st.Effect != effectDeny {
			fail(codeStatementEffect, "Effect %q is not Allow or Deny", st.Effect)
		}
		one("Action", st.Action != nil, st.NotAction != nil, len(st.NotAction) == 0, codeStatementNoAction)
		if trust {
			one("Principal", st.Principal.present, st.NotPrincipal.present, st.NotPrincipal.empty(), codeStatementNoPrincipal)
			continue
		}
		one("Resource", st.Resource != nil, st.NotResource != nil, len(st.NotResource) == 0, codeStatementNoResource)
		if st.Principal.present || st.NotPrincipal.present {
			fail(codeDocumentInvalid, "Principal or NotPrincipal in an identity policy")
		}
	}
	if bad != nil {
		return document{}, bad
	}
	return d, nil
}

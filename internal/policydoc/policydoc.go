// Package policydoc reads AWS policy documents: the JSON that IAM, S3,
// Lambda, KMS and SQS policies share. It refuses what does not follow AWS's grammar, so that no
// service has to guess what a policy means.
package policydoc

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

// The codes of the faults Parse returns.
const (
	CodeInvalid     = "E_POLICY_DOCUMENT_INVALID"
	CodeEffect      = "E_STATEMENT_EFFECT"
	CodeNoAction    = "E_STATEMENT_NO_ACTION"
	CodeNoResource  = "E_STATEMENT_NO_RESOURCE"
	CodeNoPrincipal = "E_STATEMENT_NO_PRINCIPAL"
)

// Kind says which elements a statement must have, and which it can't.
type Kind int

const (
	Identity Kind = iota // attached to a user, role or group: a Resource, never a Principal
	Trust                // a role's trust policy: a Principal; a Resource isn't checked
	Resource             // attached to a resource, such as a bucket: both
)

// OneOrMany reads one value or a list of them, each of one of the JSON kinds
// (a jsontext.Kind per character). The list is empty, never nil, for [].
func OneOrMany[T any](dec *jsontext.Decoder, kinds string) ([]T, error) {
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

// Strings is an IAM policy element that may be one string or a list. It is nil
// when the policy does not have it, and empty for [].
type Strings []string

func (s *Strings) UnmarshalJSONFrom(dec *jsontext.Decoder) (err error) {
	*s, err = OneOrMany[string](dec, `"`)
	return err
}

// Condition is operator -> key -> values: each operator's keys as captured.
type Condition map[string]jsontext.Value

// ConditionValues is the values of one condition key.
type ConditionValues []any

func (c *ConditionValues) UnmarshalJSONFrom(dec *jsontext.Decoder) (err error) {
	*c, err = OneOrMany[any](dec, `"tf0`)
	return err
}

func (c *Condition) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	null := dec.PeekKind() == 'n'
	if err := json.UnmarshalDecode(dec, (*map[string]jsontext.Value)(c)); err != nil || null {
		return cmp.Or(err, errors.New("null is not allowed here"))
	}
	for _, op := range slices.Sorted(maps.Keys(*c)) {
		var keys map[string]ConditionValues
		if err := json.Unmarshal((*c)[op], &keys); err != nil || keys == nil {
			return fmt.Errorf("%s is not key -> value: %w", op, cmp.Or(err, errors.New("null")))
		}
	}
	return nil
}

// Principals is who a statement names; Principal "*" counts as AWS "*".
type Principals struct {
	AWS, Service, Federated, CanonicalUser Strings
	Present                                bool `json:"-"` // the statement has the key, if only as {}
}

func (p *Principals) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	p.Present = true
	switch dec.PeekKind() {
	case 'n':
		return errors.New("null is not allowed here")
	case '"':
		if err := json.UnmarshalDecode(dec, &p.AWS); err != nil || p.AWS[0] != "*" {
			return cmp.Or(err, errors.New(`neither "*" nor an object`))
		}
		return nil
	}
	type object Principals // without this method
	return json.UnmarshalDecode(dec, (*object)(p))
}

// Empty reports a list without principals, or no list at all.
func (p Principals) Empty() bool {
	lists := slices.DeleteFunc([]Strings{p.AWS, p.Service, p.Federated, p.CanonicalUser}, func(l Strings) bool { return l == nil })
	return len(lists) == 0 || slices.ContainsFunc(lists, func(l Strings) bool { return len(l) == 0 })
}

// Effect is Allow or Deny in every parsed document.
type Effect string

const (
	Allow Effect = "Allow"
	Deny  Effect = "Deny"
)

// Statement is one statement, with nil for an element it does not have.
type Statement struct {
	Sid                     string
	Effect                  Effect
	Action, NotAction       Strings
	Resource, NotResource   Strings
	Condition               Condition
	Principal, NotPrincipal Principals
	Variables               bool `json:"-"` // the policy's Version has variables: ${aws:username} is one only then
}

// Idle reports an identity statement that applies to nothing, because its
// Action or Resource is an empty list.
func (s Statement) Idle() bool {
	return len(s.Action)+len(s.NotAction) == 0 || len(s.Resource)+len(s.NotResource) == 0
}

// Statements is one statement or a list of them.
type Statements []Statement

func (s *Statements) UnmarshalJSONFrom(dec *jsontext.Decoder) (err error) {
	*s, err = OneOrMany[Statement](dec, "{")
	return err
}

// Document is a policy that follows AWS's grammar: see Parse.
type Document struct {
	Version, Id string
	Statement   Statements
	Text        string `json:"-"` // the whole policy as captured, decoded: see Decode
}

// Allows reports whether s covers action, through Action or as an
// Allow with NotAction that does not list it. It returns how:
//
//	named       every pattern that covers it is the action's exact name
//	wildcard    at least one covers it through * or ?
//	not_action  a NotAction that does not list it
func (s Statement) Allows(action string) (match string, ok bool) {
	for _, pat := range s.Action {
		if !ActionMatches(pat, action) {
			continue
		}
		if !strings.EqualFold(pat, action) {
			return "wildcard", true
		}
		match = "named"
	}
	if match != "" || len(s.NotAction) == 0 {
		return match, match != ""
	}
	for _, pat := range s.NotAction {
		if ActionMatches(pat, action) {
			return "", false
		}
	}
	return "not_action", true
}

// StatementID names a statement for evidence: its Sid, else its position.
func StatementID(st Statement, i int) string {
	if st.Sid != "" {
		return st.Sid
	}
	return "#" + strconv.Itoa(i)
}

// ActionMatches compares an IAM action pattern (with * and ?) to an action.
// Actions are case-insensitive.
func ActionMatches(pattern, action string) bool {
	return match(pattern, action, lower)
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}

// AnyRun in Glob's text stands for any run of characters: only a * matches it.
const AnyRun = "\x03"

// Glob matches * (any run, including empty) and ? (one character).
func Glob(p, s string) bool {
	return match(p, s, func(c byte) byte { return c })
}

// match is Glob for texts as read has them.
func match(p, s string, read func(byte) byte) bool {
	star, mark := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(p) && (p[i] == '?' && s[j] != AnyRun[0] || read(p[i]) == read(s[j])):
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

// Variable is ${name} or ${name, 'default'}.
var Variable = regexp.MustCompile(`(?s)\$\{(.*?)(?:, *'([^']*)')?\}`)

// Plain hides * and ? in text that is not a pattern, so that Glob compares
// them as any other character. Both sides of a comparison need it.
var Plain = strings.NewReplacer("*", "\x01", "?", "\x02")

// Decode returns a policy document as captured in plain JSON. IAM
// APIs return documents URL-encoded (GetAccountAuthorizationDetails,
// GetPolicyVersion); Steampipe decodes them. Normalizing is the transform's
// job, so both forms are accepted here and nowhere else.
func Decode(text string) (string, error) {
	if strings.HasPrefix(strings.TrimSpace(text), "%") {
		return url.QueryUnescape(text)
	}
	return text, nil
}

// Parse reads a policy document as captured, in either form: the only
// way to get one. It refuses what does not follow AWS's grammar for its kind,
// and returns each fault with its code. label names the policy.
func Parse(label, text string, kind Kind) (Document, transform.Violations) {
	var bad transform.Violations
	d := Document{Version: "2008-10-17"} // what AWS assumes without one
	text, err := Decode(text)
	if err == nil {
		err = json.Unmarshal([]byte(text), &d, json.RejectUnknownMembers(true))
	}
	if err != nil {
		bad.Add(CodeInvalid, "%s: %v", label, err)
		return Document{}, bad
	}
	d.Text = text
	if d.Version != "2008-10-17" && d.Version != "2012-10-17" {
		bad.Add(CodeInvalid, "%s: Version %q is not 2012-10-17 or 2008-10-17", label, d.Version)
	}
	if d.Statement == nil {
		bad.Add(CodeInvalid, "%s: no Statement", label)
	}
	for i, st := range d.Statement {
		d.Statement[i].Variables = d.Version == "2012-10-17"
		fail := func(code, format string, a ...any) {
			bad.Add(code, "%s statement %s: "+format, append([]any{label, StatementID(st, i)}, a...)...)
		}
		one := func(key string, has, hasNot, emptyNot bool, none string) {
			switch {
			case !has && !hasNot:
				fail(none, "no %s or Not%s", key, key)
			case has && hasNot:
				fail(CodeInvalid, "both %s and Not%s", key, key)
			case hasNot && emptyNot: // "nothing excluded" could mean everything: not guessed
				fail(CodeInvalid, "empty Not%s", key)
			}
		}
		if st.Effect != Allow && st.Effect != Deny {
			fail(CodeEffect, "Effect %q is not Allow or Deny", st.Effect)
		}
		one("Action", st.Action != nil, st.NotAction != nil, len(st.NotAction) == 0, CodeNoAction)
		if kind != Identity {
			one("Principal", st.Principal.Present, st.NotPrincipal.Present, st.NotPrincipal.Empty(), CodeNoPrincipal)
		}
		if kind != Trust {
			one("Resource", st.Resource != nil, st.NotResource != nil, len(st.NotResource) == 0, CodeNoResource)
		}
		if kind == Identity && (st.Principal.Present || st.NotPrincipal.Present) {
			fail(CodeInvalid, "Principal or NotPrincipal in an identity policy")
		}
	}
	if bad != nil {
		return Document{}, bad
	}
	return d, nil
}

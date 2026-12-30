package iam

import (
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
)

type policyVersion struct {
	id        string
	isDefault bool
	doc       document
}

// hasBroaderVersion reports whether one of p's customer policies has a
// non-default version that could give more access than its default version.
func hasBroaderVersion(p principal, versions []policyVersion) bool {
	var def *document
	for i, v := range versions {
		if v.isDefault {
			def = &versions[i].doc
		}
	}
	if def == nil {
		return false
	}
	for _, v := range versions {
		if !v.isDefault && broader(p, v.doc, *def) {
			return true
		}
	}
	return false
}

// broader reports whether switching from def to other could give p more
// access: other allows something that def doesn't, or def denies something that
// other doesn't. What can't be decided counts as broader, so a gap never reads
// as safe.
func broader(p principal, other, def document) bool {
	return len(notCovered(p, def, p, other, effectAllow)) > 0 || len(notCovered(p, other, p, def, effectDeny)) > 0
}

// notCovered lists what q's document b has with this effect and p's a doesn't.
// Each action of b with each resource of it needs one statement of a that
// covers both, with no Condition or the same one; another pair may have
// another. Variables are read as whose document it is, and the same Condition
// is another one for another caller, unless it says nothing about the caller.
func notCovered(p principal, a document, q principal, b document, e effect) []string {
	var out []string
	for _, sb := range b.Statement {
		if sb.Effect != e {
			continue
		}
		for _, action := range actionsOfStatement(sb).split() {
			for _, resource := range resourcesOfStatement(sb, q).split() {
				if !slices.ContainsFunc(a.Statement, func(sa statement) bool {
					return sa.Effect == e && actionsOfStatement(sa).covers(action) && resourcesOfStatement(sa, p).covers(resource) &&
						(len(sa.Condition) == 0 || slices.Equal(conditionKeys(sa), conditionKeys(sb)) && (p.arn == q.arn || sameForAll(sa)))
				}) {
					out = append(out, describe(action, resource, sb))
				}
			}
		}
	}
	return out
}

// describe names an action on a resource, as the policy spells them. A resource
// of * is left out: "s3:*", "s3:GetObject on arn:aws:s3:::b/*".
func describe(action, resource patterns, s statement) string {
	name := func(a patterns) string {
		var texts []string
		for _, p := range a.list {
			texts = append(texts, p.text)
		}
		switch {
		case !a.not:
			return strings.Join(texts, ", ")
		case texts == nil:
			return "*"
		}
		return "everything except " + strings.Join(texts, ", ")
	}
	out := name(action)
	if on := name(resource); on != "*" {
		out += " on " + on
	}
	if len(s.Condition) > 0 {
		out += " (with a Condition)"
	}
	return out
}

// pattern is one action or resource pattern, ready for glob.
type pattern struct {
	text, read string
	unknown    bool   // it has a variable whose value the snapshot can't tell, a * in read
	caller     string // whose variables it has
}

// asText makes a pattern the text that another one is compared with: only a *
// matches its *, and only a * or a ? its ?.
var asText = strings.NewReplacer("*", anyRun, "?", "\x04")

// covers reports whether a matches everything that b does.
func (a pattern) covers(b pattern) bool {
	if a.unknown {
		return b.unknown && a.text == b.text && a.caller == b.caller // the same variables, for the same caller
	}
	return glob(a.read, asText.Replace(b.read))
}

// overlaps reports whether something may match both a and b.
func (a pattern) overlaps(b pattern) bool {
	i := strings.IndexAny(b.read, "*?")
	switch {
	case i < 0:
		return glob(a.read, b.read)
	case !strings.ContainsAny(a.read, "*?"):
		return glob(b.read, a.read)
	}
	return couldReachType(a.read, b.read[:i])
}

// patterns is what a statement's Action or Resource lists or, with not, what
// its NotAction or NotResource leaves out.
type patterns struct {
	list []pattern
	not  bool
}

// split returns each pattern on its own. What a NotAction or NotResource
// covers can't be split, and stays whole.
func (a patterns) split() []patterns {
	if a.not {
		return []patterns{a}
	}
	var out []patterns
	for _, p := range a.list {
		out = append(out, patterns{list: []pattern{p}})
	}
	return out
}

// covers reports whether a has everything that b has, as far as one pattern
// at a time can tell.
func (a patterns) covers(b patterns) bool {
	if a.not && !b.not {
		return !slices.ContainsFunc(a.list, func(out pattern) bool { return slices.ContainsFunc(b.list, out.overlaps) })
	}
	from, to := a.list, b.list
	switch {
	case a.not && b.not: // b leaves out all that a does
		from, to = b.list, a.list
	case b.not:
		to = []pattern{{text: "*", read: "*"}}
	}
	return !slices.ContainsFunc(to, func(t pattern) bool {
		return !slices.ContainsFunc(from, func(f pattern) bool { return f.covers(t) })
	})
}

func actionsOfStatement(s statement) patterns {
	out := patterns{not: len(s.NotAction) > 0}
	for _, a := range slices.Concat(s.Action, s.NotAction) { // a statement has one of them
		out.list = append(out.list, pattern{text: a, read: strings.ToLower(a)})
	}
	return out
}

// resourcesOfStatement leaves out the patterns that match nothing.
func resourcesOfStatement(s statement, p principal) patterns {
	out := patterns{not: len(s.NotResource) > 0}
	for _, r := range slices.Concat(s.Resource, s.NotResource) {
		read, unknown, ok := readVariables(s, p, r)
		if ok && !impossibleName(read) {
			out.list = append(out.list, pattern{text: r, read: read, unknown: len(unknown) > 0, caller: p.arn})
		}
	}
	return out
}

// impossibleName reports a resource of IAM whose name has a character that no
// IAM name can have, such as a variable in a policy without them.
func impossibleName(resource string) bool {
	arn := strings.SplitN(resource, ":", 6)
	name := resource[strings.LastIndex(resource, "/")+1:]
	return len(arn) == 6 && arn[2] == "iam" && strings.ContainsAny(name, "${}") && !strings.Contains(name, "*")
}

// conditionKeys is a statement's Condition in one order: each operator and
// key with its values.
func conditionKeys(s statement) []string {
	var out []string
	for op, body := range s.Condition {
		var keys map[string]conditionValues
		if err := json.Unmarshal(body, &keys); err != nil {
			panic(err) // parseDocument has read it
		}
		for key, values := range keys {
			var vs []string
			for _, v := range values {
				text := fmt.Sprint(v)
				vs = append(vs, fmt.Sprintf("%q %t", text, s.Variables && strings.Contains(text, "${")))
			}
			slices.Sort(vs)
			out = append(out, fmt.Sprintf("%q %q %s", strings.ToLower(op), strings.ToLower(key), vs))
		}
	}
	slices.Sort(out)
	return out
}

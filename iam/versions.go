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
	return !coversAll(p, def, other, effectAllow) || !coversAll(p, other, def, effectDeny)
}

// coversAll reports whether a's statements with this effect cover b's. Each
// action of b with each resource of it needs one statement of a that covers
// both, with no Condition or the same one; another pair may have another.
func coversAll(p principal, a, b document, e effect) bool {
	for _, sb := range b.Statement {
		if sb.Effect != e {
			continue
		}
		for _, action := range actionsOfStatement(sb).split() {
			for _, resource := range resourcesOfStatement(sb, p).split() {
				if !slices.ContainsFunc(a.Statement, func(sa statement) bool {
					return sa.Effect == e && actionsOfStatement(sa).covers(action) && resourcesOfStatement(sa, p).covers(resource) &&
						(len(sa.Condition) == 0 || slices.Equal(conditionKeys(sa), conditionKeys(sb)))
				}) {
					return false
				}
			}
		}
	}
	return true
}

// pattern is one action or resource pattern, ready for glob.
type pattern struct {
	text, read string
	unknown    bool // it has a variable whose value the snapshot can't tell, a * in read
}

// asText makes a pattern the text that another one is compared with: only a *
// matches its *, and only a * or a ? its ?.
var asText = strings.NewReplacer("*", anyRun, "?", "\x04")

// covers reports whether a matches everything that b does.
func (a pattern) covers(b pattern) bool {
	if a.unknown {
		return b.unknown && a.text == b.text // the same variables, for the same caller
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
		a = strings.ToLower(a)
		out.list = append(out.list, pattern{text: a, read: a})
	}
	return out
}

// resourcesOfStatement leaves out the patterns that match nothing.
func resourcesOfStatement(s statement, p principal) patterns {
	out := patterns{not: len(s.NotResource) > 0}
	for _, r := range slices.Concat(s.Resource, s.NotResource) {
		read, unknown, ok := readVariables(s, p, r)
		if ok && !impossibleName(read) {
			out.list = append(out.list, pattern{r, read, len(unknown) > 0})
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

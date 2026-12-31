package iam

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// maxStates limits how many states of one principal are tried. Above it, all
// that can go is gone and each Allow stays, so a gap never reads as safe.
const maxStates = 200

// What a change makes of a policy or boundary. Above asIs: that version, from 1.
const (
	asIs   = 0
	gone   = -1
	noDeny = -2 // written anew: its Deny statements are gone, and what it allows stays
	noneOf = -3 // noDeny, and what the other versions allow too: see maxStates
)

// change is one way to take a block off a principal, or to switch a version.
type change struct {
	action, resource string
	does             string // for permission_delta, about the principal's own blocks
	units            []int  // the policies; after them the boundary, then the groups
	to               int
}

// state is what a principal can become.
type state struct {
	principal
	at     []int    // what became of each unit
	depth  int      // how many changes it takes
	before []int    // the states on the way, as places in the list
	ways   []string // the changes, for permission_delta
}

// changesOf lists the changes that can take a Deny or boundary off t: those that
// unblock knows for a target, and writing a policy anew. With every, also the
// versions of its other policies.
func changesOf(t principal, every bool) []change {
	switches := func(arn string) bool { return every && len(t.ownPolicies[arn]) > 1 }
	if t.boundary == nil && !slices.ContainsFunc(t.policies, func(pol policy) bool { return hasDeny(pol.Doc) || switches(pol.Source) }) {
		return nil // as for most
	}
	var out []change
	const itsDeny, itsBoundary = " its own Deny", " its own permissions boundary"
	add := func(to int, action, resource, does string, units ...int) {
		out = append(out, change{action, resource, does, units, to})
	}
	boundary := len(t.policies)
	of, denies := map[string][]int{}, map[string]bool{} // by policy ARN or group ARN
	for i, pol := range t.policies {
		of[pol.Source] = append(of[pol.Source], i)
		if pol.group != "" {
			of[pol.group] = append(of[pol.group], i)
		}
		if !hasDeny(pol.Doc) {
			continue
		}
		denies[pol.Source], denies[pol.group] = true, true
		kind, owner := kinds[t.kind], t.arn
		if pol.group != "" {
			kind, owner = "Group", pol.group
		}
		if strings.HasPrefix(pol.Source, "inline:") {
			add(gone, "iam:Delete"+kind+"Policy", owner, "removes"+itsDeny, i)
			add(noDeny, "iam:Put"+kind+"Policy", owner, "replaces"+itsDeny, i)
		} else {
			add(gone, "iam:Detach"+kind+"Policy", owner, "removes"+itsDeny, i)
		}
	}
	for i, g := range t.groups {
		if denies[g] {
			add(gone, "iam:RemoveUserFromGroup", g, "removes"+itsDeny, append(slices.Clone(of[g]), boundary+1+i)...)
		}
	}
	versions := func(arn string, all []policyVersion, units []int) {
		does := "changes" + itsBoundary
		if denies[arn] {
			does = "removes" + itsDeny
		}
		add(noDeny, "iam:CreatePolicyVersion", arn, does, units...)
		if all == nil { // the snapshot doesn't say what they are
			add(noDeny, "iam:SetDefaultPolicyVersion", arn, does, units...)
		}
		for i, v := range all {
			to := i + 1
			if v.isDefault {
				to = asIs
			}
			add(to, "iam:SetDefaultPolicyVersion", arn, does, units...)
		}
	}
	for _, arn := range ownPolicies(t) {
		units := of[arn]
		if arn == t.boundaryARN {
			units = append(slices.Clone(units), boundary)
		}
		if switches(arn) || denies[arn] || arn == t.boundaryARN {
			versions(arn, t.ownPolicies[arn], units)
		}
	}
	if t.boundary != nil {
		add(gone, "iam:Delete"+kinds[t.kind]+"PermissionsBoundary", t.arn, "removes"+itsBoundary, boundary)
		add(gone, "iam:Put"+kinds[t.kind]+"PermissionsBoundary", t.arn, "replaces"+itsBoundary, boundary)
		if _, own := t.ownPolicies[t.boundaryARN]; !own && !strings.Contains(t.boundaryARN, ":iam::aws:") { // AWS's own policies get no version
			versions(t.boundaryARN, t.boundaryVersions, []int{boundary})
		}
	}
	return out
}

// in returns t with what became of each unit. With asCaptured, each statement
// that allows something is at its place in the policy as captured, for the
// evidence, and what only another version allows is left out.
func (t principal) in(at []int, asCaptured bool) principal {
	q, boundary := t, len(t.policies)
	q.policies, q.groups, q.ownPolicies = nil, nil, map[string][]policyVersion{}
	for i, pol := range t.policies {
		if at[i] == gone {
			continue
		}
		all, own := t.ownPolicies[pol.Source]
		captured := pol.Doc
		pol.Doc = versionOf(captured, all, at[i])
		if asCaptured && at[i] != asIs {
			other := pol.Doc
			pol.Doc = versionOf(captured, nil, noDeny)
			for _, s := range other.Statement {
				if s.Effect == effectDeny {
					pol.Doc.Statement = append(pol.Doc.Statement, s)
				}
			}
		}
		q.policies = append(q.policies, pol)
		if own {
			q.ownPolicies[pol.Source] = all
		}
	}
	switch v := at[boundary]; {
	case v > asIs:
		q.boundary = &t.boundaryVersions[v-1].doc
	case v != asIs:
		q.boundary, q.boundaryARN, q.boundaryVersions = nil, "", nil
	}
	for i, g := range t.groups {
		if at[boundary+1+i] == asIs {
			q.groups = append(q.groups, g)
		}
	}
	return q
}

// versionOf is a policy after a change.
func versionOf(d document, versions []policyVersion, to int) document {
	if to == asIs {
		return d
	}
	if to > asIs {
		return versions[to-1].doc
	}
	d.Statement = slices.Clone(d.Statement)
	if to == noneOf {
		for _, v := range versions {
			d.Statement = append(d.Statement, v.doc.Statement...)
		}
	}
	for i, s := range d.Statement {
		if s.Effect == effectDeny {
			d.Statement[i] = statement{} // applies to nothing, and the others keep their places
		}
	}
	return d
}

// after returns what a change makes of the units, and whether that can help: it
// takes away a Deny or a boundary, or switches a version.
func (t principal) after(at []int, c change) (next []int, helps bool) {
	next, boundary := slices.Clone(at), len(t.policies)
	helps = c.to >= asIs
	for _, u := range c.units {
		switch {
		case next[u] == gone:
			continue
		case u == boundary && c.to < asIs:
			next[u], helps = gone, true
			continue
		case u < boundary && hasDeny(versionOf(t.policies[u].Doc, t.ownPolicies[t.policies[u].Source], at[u])):
			helps = true
		}
		next[u] = c.to
	}
	return next, helps && !slices.Equal(next, at)
}

func (c change) line() string {
	return "the principal can " + c.action + " on " + c.resource + ", which " + c.does
}

// states returns t and all that it can become, by the changes that can allows.
// can gets t as it is by then, so one change can allow the next.
func states(t principal, every bool, can func(now principal, action, resource string) bool) []state {
	changes := changesOf(t, every)
	out := []state{{principal: t, at: make([]int, len(t.policies)+1+len(t.groups))}}
	place := map[string]int{fmt.Sprint(out[0].at): 0}
	for i := 0; i < len(out); i++ {
		for _, c := range changes {
			at, helps := t.after(out[i].at, c)
			if !helps {
				continue
			}
			key := fmt.Sprint(at)
			j, known := place[key]
			if known && out[j].depth <= out[i].depth || !can(out[i].principal, c.action, c.resource) {
				continue
			}
			if !known {
				if len(out) == maxStates {
					return append(out, loosest(t, len(out), changes, can))
				}
				j = len(out)
				place[key] = j
				out = append(out, state{principal: t.in(at, false), at: at, depth: out[i].depth + 1})
			}
			out[j].before = union(out[j].before, append(slices.Clip(out[i].before), i))
			out[j].ways = union(out[j].ways, append(slices.Clip(out[i].ways), c.line()))
		}
	}
	return out
}

// loosest is t without anything that can go, but with all that its policies
// allow. It comes after n other states.
func loosest(t principal, n int, changes []change, can func(now principal, action, resource string) bool) state {
	out := state{principal: t, at: make([]int, len(t.policies)+1+len(t.groups))}
	for i := range n {
		out.before = append(out.before, i)
	}
	for again := true; again; {
		again = false
		for _, c := range changes {
			if !can(out.principal, c.action, c.resource) {
				continue
			}
			out.ways = union(out.ways, []string{c.line()})
			for _, u := range c.units {
				to := noneOf
				if u == len(t.policies) {
					to = gone
				}
				if u <= len(t.policies) && out.at[u] != to {
					out.at[u], again = to, true
				}
			}
			out.principal = t.in(out.at, false)
		}
	}
	return out
}

// union returns what a or b has, sorted, each once.
func union[T cmp.Ordered](a, b []T) []T {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

package iam

import (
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
	units            []int // the policies; after them the boundary, then the groups
	to               int
}

// changesOf lists the changes that can take a Deny or boundary off t: those that
// unblock knows for a target, and writing a policy anew. With every, also the
// versions of its other policies.
func changesOf(t principal, every bool) []change {
	var out []change
	add := func(to int, action, resource string, units ...int) {
		out = append(out, change{action, resource, units, to})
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
			add(gone, "iam:Delete"+kind+"Policy", owner, i)
			add(noDeny, "iam:Put"+kind+"Policy", owner, i)
		} else {
			add(gone, "iam:Detach"+kind+"Policy", owner, i)
		}
	}
	for i, g := range t.groups {
		if denies[g] {
			add(gone, "iam:RemoveUserFromGroup", g, append(slices.Clone(of[g]), boundary+1+i)...)
		}
	}
	versions := func(arn string, all []policyVersion, units []int) {
		add(noDeny, "iam:CreatePolicyVersion", arn, units...)
		if all == nil { // the snapshot doesn't say what they are
			add(noDeny, "iam:SetDefaultPolicyVersion", arn, units...)
		}
		for i, v := range all {
			to := i + 1
			if v.isDefault {
				to = asIs
			}
			add(to, "iam:SetDefaultPolicyVersion", arn, units...)
		}
	}
	for _, arn := range ownPolicies(t) {
		units := of[arn]
		if arn == t.boundaryARN {
			units = append(slices.Clone(units), boundary)
		}
		if every || denies[arn] || arn == t.boundaryARN {
			versions(arn, t.ownPolicies[arn], units)
		}
	}
	if t.boundary != nil {
		add(gone, "iam:Delete"+kinds[t.kind]+"PermissionsBoundary", t.arn, boundary)
		add(gone, "iam:Put"+kinds[t.kind]+"PermissionsBoundary", t.arn, boundary)
		if _, own := t.ownPolicies[t.boundaryARN]; !own && !strings.Contains(t.boundaryARN, ":iam::aws:") { // AWS's own policies get no version
			versions(t.boundaryARN, t.boundaryVersions, []int{boundary})
		}
	}
	return out
}

// in returns t as it is in a state: what became of each unit.
func (t principal) in(state []int) principal {
	q, boundary := t, len(t.policies)
	q.policies, q.groups, q.ownPolicies = nil, nil, map[string][]policyVersion{}
	for i, pol := range t.policies {
		if state[i] == gone {
			continue
		}
		pol.Doc = versionOf(pol.Doc, t.ownPolicies[pol.Source], state[i])
		q.policies = append(q.policies, pol)
		if all, own := t.ownPolicies[pol.Source]; own {
			q.ownPolicies[pol.Source] = all
		}
	}
	switch s := state[boundary]; {
	case s > asIs:
		q.boundary = &t.boundaryVersions[s-1].doc
	case s != asIs:
		q.boundary, q.boundaryARN, q.boundaryVersions = nil, "", nil
	}
	for i, g := range t.groups {
		if state[boundary+1+i] == asIs {
			q.groups = append(q.groups, g)
		}
	}
	return q
}

// versionOf is a policy after a change, each statement at its place.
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
			d.Statement[i] = statement{}
		}
	}
	return d
}

// states returns t and what it can become, by the changes that can allows. can
// gets t as it is by then, so one change can allow the next.
func states(t principal, every bool, can func(now principal, action, resource string) bool) []principal {
	changes := changesOf(t, every)
	boundary := len(t.policies)
	all, out := [][]int{make([]int, boundary+1+len(t.groups))}, []principal{t}
	seen := map[string]bool{fmt.Sprint(all[0]): true}
	for i := 0; i < len(all); i++ {
		for _, c := range changes {
			next := slices.Clone(all[i])
			useful := c.to >= asIs
			for _, u := range c.units {
				if next[u] == gone {
					continue
				}
				next[u] = c.to
				if u == boundary {
					if c.to < asIs {
						next[u] = gone
					}
					useful = true
				} else if u < boundary {
					useful = useful || hasDeny(versionOf(t.policies[u].Doc, t.ownPolicies[t.policies[u].Source], all[i][u]))
				}
			}
			key := fmt.Sprint(next)
			if !useful || seen[key] || !can(out[i], c.action, c.resource) {
				continue
			}
			if len(all) == maxStates {
				return append(out, loosest(t, changes, can))
			}
			seen[key] = true
			all, out = append(all, next), append(out, t.in(next))
		}
	}
	return out
}

// loosest is t without anything that can go, but with all that a policy allows.
func loosest(t principal, changes []change, can func(now principal, action, resource string) bool) principal {
	state := make([]int, len(t.policies)+1+len(t.groups))
	for again := true; again; {
		again = false
		for _, c := range changes {
			if !can(t.in(state), c.action, c.resource) {
				continue
			}
			for _, u := range c.units {
				to := noneOf
				if u == len(t.policies) {
					to = gone
				}
				if u <= len(t.policies) && state[u] != to {
					state[u], again = to, true
				}
			}
		}
	}
	return t.in(state)
}

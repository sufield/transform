package iam

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// theBoundary stands for a permissions boundary beside the indexes of policies.
const theBoundary = -1

// maxMixes limits how many mixes of policy versions unblock tries. Above it, a
// policy counts as one without a Deny, so a gap never reads as safe.
const maxMixes = 200

// removal is a way to take blocks off a target.
type removal struct {
	line  string // for permission_delta
	units []int  // the policies that it takes away, or theBoundary
}

// unblock returns what gain finds only after p removes or replaces a Deny or
// the boundary of t, or switches a version of a policy that t has, and the ways
// to do that. q is who has t's access: t itself or, for a group, the user who
// joins it, with t's policies as the last ones; the others stay as they are.
func unblock(p, q, t principal, now time.Time, gain func(principal) []string) map[string][]string {
	first := len(q.policies) - len(t.policies)
	unit := map[string][]int{} // policy ARN -> where q has it
	groups := map[string][]int{}
	alone := map[int]bool{} // policies with a Deny that p can remove one by one
	var ways []removal
	add := func(action, resource, does string, units ...int) bool {
		ok := may(p, action, resource, now)
		if ok {
			ways = append(ways, removal{"the principal can " + action + " on " + resource + ", which " + does, units})
		}
		return ok
	}
	ofT := " of " + t.arn
	for i, pol := range q.policies {
		unit[pol.Source] = append(unit[pol.Source], i)
		if i < first {
			continue
		}
		if pol.group != "" {
			groups[pol.group] = append(groups[pol.group], i)
		}
		if !hasDeny(pol.Doc) {
			continue
		}
		action, kind, owner, does := "iam:Detach", kinds[t.kind], t.arn, "removes its Deny"
		if strings.HasPrefix(pol.Source, "inline:") {
			action = "iam:Delete"
		}
		if pol.group != "" {
			kind, owner, does = "Group", pol.group, "removes a Deny"+ofT
		}
		alone[i] = add(action+kind+"Policy", owner, does, i)
	}
	leave := map[string]bool{}
	for _, g := range t.groups {
		if slices.ContainsFunc(groups[g], func(i int) bool { return hasDeny(q.policies[i].Doc) }) {
			leave[g] = add("iam:RemoveUserFromGroup", g, "removes a Deny"+ofT, groups[g]...)
		}
	}
	versions := map[string][]document{} // policy ARN -> the other versions that p can switch to
	others := func(arn string, all []policyVersion) {
		if len(all) > 1 && may(p, "iam:SetDefaultPolicyVersion", arn, now) {
			for _, v := range all {
				if !v.isDefault {
					versions[arn] = append(versions[arn], v.doc)
				}
			}
		}
	}
	for arn, all := range t.ownPolicies {
		others(arn, all)
	}
	unbound := false
	if t.boundary != nil {
		n, changes := len(ways), "changes the permissions boundary"+ofT
		add("iam:Delete"+kinds[t.kind]+"PermissionsBoundary", t.arn, "removes its permissions boundary", theBoundary)
		add("iam:Put"+kinds[t.kind]+"PermissionsBoundary", t.arn, "replaces its permissions boundary", theBoundary)
		if !strings.Contains(t.boundaryARN, ":iam::aws:") { // AWS's own policies get no version from p
			add("iam:CreatePolicyVersion", t.boundaryARN, changes, theBoundary)
			if t.boundaryVersions == nil {
				add("iam:SetDefaultPolicyVersion", t.boundaryARN, changes, theBoundary)
			}
			others(t.boundaryARN, t.boundaryVersions)
		}
		unbound = len(ways) > n
	}
	if len(ways) == 0 && len(versions) == 0 {
		return nil
	}

	// after is what q gains without the policies in gone, and with other
	// versions of some policies.
	after := func(gone map[int]bool, version map[string]document) []string {
		s := q
		s.policies = nil
		for i, pol := range q.policies {
			if d, ok := version[pol.Source]; ok {
				pol.Doc = d
			}
			if !gone[i] {
				s.policies = append(s.policies, pol)
			}
		}
		if gone[theBoundary] {
			s.boundary = nil
		} else if d, ok := version[q.boundaryARN]; ok && q.boundary != nil {
			s.boundary = &d
		}
		return gain(s)
	}
	before := gain(q)
	found := map[string][]string{}
	try := func(gone map[int]bool, version map[string]document) {
		fresh := slices.DeleteFunc(after(gone, version), func(g string) bool { return slices.Contains(before, g) })
		if len(fresh) == 0 {
			return
		}
		// name adds line to what q gains with a change, and not without it.
		name := func(line string, with, without []string) {
			for _, g := range fresh {
				if slices.Contains(with, g) && !slices.Contains(without, g) && !slices.Contains(found[g], line) {
					found[g] = append(found[g], line)
				}
			}
		}
		for _, w := range ways {
			name(w.line, after(put(gone, true, w.units), version), after(put(gone, false, w.units), version))
		}
		for arn, list := range versions {
			kept := put(gone, false, unit[arn])
			if arn == q.boundaryARN {
				kept = put(kept, false, []int{theBoundary})
			}
			without := after(kept, with(version, arn, nil))
			if d, ok := version[arn]; ok {
				list = append(slices.Clone(list), d) // it may be none of them: see maxMixes
			}
			for _, d := range list {
				line := "the principal can iam:SetDefaultPolicyVersion on " + arn
				switch {
				case arn == q.boundaryARN:
					line += ", which changes the permissions boundary" + ofT
				case !allowsOther(q, d, q.policies[unit[arn][0]].Doc):
					line += ", which removes a Deny" + ofT
				}
				name(line, after(kept, with(version, arn, &d)), without)
			}
		}
	}

	// One statement allows, and all that p can remove blocks nothing any more.
	// So it is enough to remove everything, but for one policy each time: the
	// one with that statement.
	const none = -2
	for keep := none; keep < len(q.policies); keep++ {
		if keep == theBoundary {
			continue
		}
		arn, group := "", "" // of the policy to keep
		if keep >= 0 {
			arn, group = q.policies[keep].Source, q.policies[keep].group
			if keep < first || !alone[keep] && !leave[group] && versions[arn] == nil {
				continue // it stays anyway
			}
		}
		gone := map[int]bool{theBoundary: unbound}
		for i, pol := range q.policies {
			if i != keep && alone[i] {
				gone[i] = true
			}
			if i >= first && i != keep && hasDeny(pol.Doc) && !alone[i] && leave[pol.group] && pol.group != group {
				for _, j := range groups[pol.group] {
					gone[j] = true
				}
			}
		}
		mixes := []map[string]document{{}}
		choose := func(arn string, list []document, asIs bool) {
			var more []map[string]document
			for _, m := range mixes {
				if asIs {
					more = append(more, m)
				}
				for _, d := range list {
					more = append(more, with(m, arn, &d))
				}
			}
			mixes = more
		}
		for _, other := range slices.Sorted(maps.Keys(versions)) {
			list := versions[other]
			switch {
			case other == arn, other == q.boundaryARN && !unbound:
				choose(other, list, true)
			case !slices.ContainsFunc(unit[other], func(i int) bool { return !gone[i] && hasDeny(q.policies[i].Doc) }):
				// it blocks nothing
			case slices.ContainsFunc(list, func(d document) bool { return !hasDeny(d) }):
				i := slices.IndexFunc(list, func(d document) bool { return !hasDeny(d) })
				choose(other, list[i:i+1], false)
			case len(mixes)*(len(list)+1) > maxMixes:
				choose(other, []document{{}}, false)
			default:
				choose(other, list, true)
			}
		}
		for _, m := range mixes {
			try(gone, m)
		}
	}
	return found
}

func hasDeny(d document) bool {
	return slices.ContainsFunc(d.Statement, func(s statement) bool { return s.Effect == effectDeny })
}

// allowsOther reports whether d allows p something that def doesn't.
func allowsOther(p principal, d, def document) bool {
	return slices.ContainsFunc(accesses(d, p, effectAllow), func(x access) bool { return !covered(p, def, effectAllow, p, x) })
}

// put returns a copy of set with units in it or, with in false, without them.
func put(set map[int]bool, in bool, units []int) map[int]bool {
	out := maps.Clone(set)
	for _, i := range units {
		out[i] = in
	}
	return out
}

// with returns a copy of m with d for arn, or with nothing for it if d is nil.
func with(m map[string]document, arn string, d *document) map[string]document {
	out := maps.Clone(m)
	delete(out, arn)
	if d != nil {
		out[arn] = *d
	}
	return out
}

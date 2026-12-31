package iam

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sufield/transform/internal/policydoc"
)

// gives returns a function that says why a user, role or group could give p
// more access than p has: nothing if it can't. What can't be decided counts as
// more, so a gap never reads as safe. own is p without the blocks that it can
// remove, and what it was on the way there: first as captured, last as it is by
// then. More access is more than p has as captured. can says what p may do in
// any of them: a target that it changes before a removal stays changed.
func gives(own []principal, a *account) func(target string) []string {
	type answer struct{ why, freed []string } // freed: the part of why that p gets by removing a block
	known := map[string]answer{}
	p, now := own[0], own[len(own)-1]
	can := func(action, resource string) bool { return anyMay(own, action, resource, a.now) }
	direct := func(arn string) answer {
		got, ok := known[arn]
		if !ok {
			t := a.principals[arn]
			joined := t
			allows := func(q principal) []string { return allowsMore(p, q, a.now) }
			if t.kind == "group" && p.kind == "user" { // p keeps the policies, Deny and boundary that it has by then
				joined = now
				joined.policies = slices.Clone(now.policies)
				for _, pol := range t.policies {
					if i := slices.IndexFunc(now.policies, func(o policy) bool { return o.Source == pol.Source }); i >= 0 {
						pol.Doc = now.policies[i].Doc // in the version that it has by then
					}
					joined.policies = append(joined.policies, pol)
				}
				allows = func(q principal) []string {
					if len(allowsMore(p, q, a.now)) == 0 {
						return nil
					}
					// What p's own policies give by then doesn't come from the group.
					alone := q
					alone.policies = q.policies[:len(now.policies)]
					return allowsMore(alone, q, a.now)
				}
			}
			for _, lines := range unblock(can, joined, t, allows) {
				got.freed = append(got.freed, lines...)
			}
			got.why = slices.Concat(allows(joined), canRaise(can, t), got.freed)
			known[arn] = got
		}
		return got
	}
	// opened returns the roles that arn can assume only after p removes a block
	// of arn, and how p does that.
	opens := map[string]map[string][]string{}
	opened := func(arn string) map[string][]string {
		out, ok := opens[arn]
		if !ok {
			if blocked := a.blockedRoles(arn); len(blocked) > 0 {
				only := *a
				only.roleTrust = blocked
				t := a.principals[arn]
				out = unblock(can, t, t, func(q principal) []string { return targetSet(assumeRole(q, &only)) })
			}
			opens[arn] = out
		}
		return out
	}
	// reached lists the roles that from can come to assume, without those in seen.
	reached := func(from string, seen map[string]bool) []string {
		var out []string
		// A group assumes no role: that its members may is in what it allows.
		for next := []string{from}; len(next) > 0; next = next[1:] {
			roles := slices.Concat(a.canAssume(next[0]), slices.Sorted(maps.Keys(opened(next[0]))))
			a.now.spend(1 + len(roles))
			for _, role := range roles {
				if !seen[role] {
					seen[role] = true
					out = append(out, role)
					next = append(next, role)
				}
			}
		}
		return out
	}
	stronger := func(role string) bool { return len(direct(role).why) > 0 }
	answers := map[string][]string{}
	return func(target string) []string {
		if target == p.arn || slices.Contains(p.groups, target) {
			return nil // what p has already
		}
		if why, ok := answers[target]; ok {
			return why
		}
		why := slices.Clone(direct(target).why)
		roles := reached(target, map[string]bool{p.arn: true, target: true})
		for _, role := range roles {
			if stronger(role) {
				why = append(why, "it can assume "+role)
				why = append(why, direct(role).freed...)
			}
		}
		for _, from := range append(roles, target) {
			for role, lines := range opened(from) {
				if role == p.arn || role == target {
					continue
				}
				if stronger(role) || slices.ContainsFunc(reached(role, map[string]bool{p.arn: true, target: true, from: true, role: true}), stronger) {
					why = append(why, lines...)
				}
			}
		}
		slices.Sort(why)
		answers[target] = slices.Compact(why)
		return answers[target]
	}
}

// blockedRoles lists the roles that a user or role can't assume, but could
// without its Deny and boundary, and with another version of its policies.
func (a *account) blockedRoles(arn string) []roleRow {
	out, ok := a.blocked[arn]
	if t := a.principals[arn]; !ok && t.kind != "group" {
		var allows document // of all versions of all its policies
		add := func(d document) {
			for _, s := range d.Statement {
				if s.Effect == effectAllow {
					allows.Statement = append(allows.Statement, s)
				}
			}
		}
		for _, pol := range t.policies {
			add(pol.Doc)
		}
		for _, versions := range t.ownPolicies {
			for _, v := range versions {
				add(v.doc)
			}
		}
		t.boundary, t.policies = nil, []policy{{Doc: allows}}
		could, can := targetSet(assumeRole(t, a)), a.canAssume(arn)
		for _, r := range a.roleTrust {
			a.now.spend(1)
			_, before := slices.BinarySearch(can, r.arn)
			if _, then := slices.BinarySearch(could, r.arn); then && !before {
				out = append(out, r)
			}
		}
		a.blocked[arn] = out
	}
	return out
}

// canAssume lists the roles that a user or role can assume in one step.
func (a *account) canAssume(arn string) []string {
	roles, ok := a.assumes[arn]
	if !ok && a.principals[arn].kind != "group" {
		roles = targetSet(assumeRole(a.principals[arn], a))
		a.assumes[arn] = roles
	}
	return roles
}

// allowsMore lists what t may do and p may not, and why. Only what t's policies
// allow counts, inside its boundary and without what its own Deny blocks.
func allowsMore(p, t principal, now clock) []string {
	now.spend(weigh(p, t))
	mine, limit := settled(p, now)
	theirs, theirLimit := settled(t, now)
	denies := accesses(mine, p, effectDeny)
	reasons := map[string]string{} // the first one of each access: a Deny says more than a missing Allow
	for _, whole := range accesses(theirs, t, effectAllow) {
		now.spend(1 + len(denies) + len(mine.Statement) + len(theirs.Statement) + len(limit.Statement) + len(theirLimit.Statement))
		add := func(part access, reason string) {
			name := describe(whole.action.narrowest(part.action), whole.resource.narrowest(part.resource), whole.from)
			if reasons[name] == "" {
				reasons[name] = reason
			}
		}
		parts := []access{whole}
		if t.boundary != nil {
			parts = whole.within(accesses(theirLimit, t, effectAllow))
		}
		for _, part := range parts {
			has := func(q principal, d document, e effect) bool {
				return covered(q, d, e, t, whole) || covered(q, d, e, t, part)
			}
			if has(t, theirs, effectDeny) {
				continue
			}
			for _, d := range part.within(denies) {
				if covered(t, theirs, effectDeny, p, d) {
					continue
				}
				reason := "the principal is denied it"
				if len(d.from.Condition) > 0 {
					reason += ", with a Condition"
				}
				add(d, reason)
			}
			if p.boundary != nil && !has(p, limit, effectAllow) {
				add(part, "the principal's permissions boundary doesn't allow all of it")
			}
			if !has(p, mine, effectAllow) {
				add(part, "the principal's policies don't allow all of it")
			}
		}
	}
	var why []string
	for name, reason := range reasons {
		why = append(why, name+" ("+reason+")")
	}
	return why
}

// settled returns the statements of all of p's policies, with every Deny of
// its boundary, and those of its boundary. A Condition that the capture time
// decides is gone, with the statement if it can't hold.
func settled(p principal, now clock) (policies, boundary document) {
	settle := func(in []statement) (out []statement) {
		for _, s := range in {
			ok, undecided := applies(s, now)
			if !ok {
				continue
			}
			if len(undecided) == 0 {
				s.Condition = nil
			}
			out = append(out, s)
		}
		return out
	}
	for _, pol := range p.policies {
		policies.Statement = append(policies.Statement, settle(pol.Doc.Statement)...)
	}
	if p.boundary != nil {
		boundary.Statement = settle(p.boundary.Statement)
		for _, s := range boundary.Statement {
			if s.Effect == effectDeny {
				policies.Statement = append(policies.Statement, s)
			}
		}
	}
	return policies, boundary
}

// kinds is how the names of IAM's actions spell a kind of principal.
var kinds = map[string]string{"user": "User", "role": "Role", "group": "Group"}

// may reports whether p may do action, which changes resource, on it.
func may(p principal, action, resource string, now clock) bool {
	return !protected(resource) && evaluate(p, []string{action}, []string{resource}, nil, "", false, now) != nil
}

// anyMay reports whether one of these may.
func anyMay(all []principal, action, resource string, now clock) bool {
	return slices.ContainsFunc(all, func(q principal) bool { return may(q, action, resource, now) })
}

// canRaise lists the ways to add any permission to t itself: a policy for it or
// for one of its groups, or a new version of a policy that it has. unblock has
// what depends on the rest of t's policies.
func canRaise(may permits, t principal) []string {
	var why []string
	can := func(action, resource string) {
		if may(action, resource) {
			why = append(why, "the principal can "+action+" on "+resource)
		}
	}
	add := func(kind, arn string) {
		can("iam:Attach"+kind+"Policy", arn)
		can("iam:Put"+kind+"Policy", arn)
	}
	add(kinds[t.kind], t.arn)
	for _, g := range t.groups {
		add("Group", g)
	}
	for _, arn := range ownPolicies(t) {
		can("iam:CreatePolicyVersion", arn)
		if t.ownPolicies[arn] == nil { // the snapshot doesn't say what the versions are
			can("iam:SetDefaultPolicyVersion", arn)
		}
	}
	return why
}

// requestKeys are condition keys that say nothing about who makes the request.
var requestKeys = map[string]bool{"aws:requestedregion": true, "aws:securetransport": true}

// sameForAll reports whether s's Condition holds for every caller or for none.
func sameForAll(s statement) bool {
	for op := range s.Condition {
		for key, values := range s.Condition.Keys(op) {
			if !requestKeys[strings.ToLower(key)] || slices.ContainsFunc(values, func(v any) bool {
				return s.Variables && policydoc.Variable.MatchString(fmt.Sprint(v))
			}) {
				return false
			}
		}
	}
	return true
}

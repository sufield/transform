package iam

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sufield/transform/internal/policydoc"
)

// gives returns a function that says why a user, role or group could give p
// more access than p has: nothing if it can't. What can't be decided counts as
// more, so a gap never reads as safe.
func gives(p principal, a *account) func(target string) []string {
	known := map[string][]string{}
	direct := func(arn string) []string {
		why, ok := known[arn]
		if !ok {
			t := a.principals[arn]
			joined := t
			if t.kind == "group" && p.kind == "user" { // p keeps its policies, Deny and boundary
				joined = p
				joined.policies = slices.Concat(p.policies, t.policies)
			}
			why = append(allowsMore(p, joined, a.now), canRaise(p, t, a.now)...)
			known[arn] = why
		}
		return why
	}
	answers := map[string][]string{}
	return func(target string) []string {
		if target == p.arn || slices.Contains(p.groups, target) {
			return nil // what p has already
		}
		if why, ok := answers[target]; ok {
			return why
		}
		why := slices.Clone(direct(target))
		// A group assumes no role: that its members may is in what it allows.
		seen := map[string]bool{p.arn: true, target: true}
		for next := slices.Clone(a.canAssume(target)); len(next) > 0; next = next[1:] {
			role := next[0]
			if seen[role] {
				continue
			}
			seen[role] = true
			if len(direct(role)) > 0 {
				why = append(why, "it can assume "+role)
			}
			next = append(next, a.canAssume(role)...)
		}
		slices.Sort(why)
		answers[target] = slices.Compact(why)
		return answers[target]
	}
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
func allowsMore(p, t principal, now time.Time) []string {
	mine, limit := settled(p, now)
	theirs, theirLimit := settled(t, now)
	denies := accesses(mine, p, effectDeny)
	reasons := map[string]string{} // the first one of each access: a Deny says more than a missing Allow
	for _, whole := range accesses(theirs, t, effectAllow) {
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
func settled(p principal, now time.Time) (policies, boundary document) {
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

// canRaise lists the ways p can add permissions to t itself: a policy for it or
// for one of its groups, or another version of a policy that it has.
func canRaise(p, t principal, now time.Time) []string {
	var why []string
	can := func(action, resource string) {
		if evaluate(p, []string{action}, []string{resource}, nil, "", false, now) != nil {
			why = append(why, "the principal can "+action+" on "+resource)
		}
	}
	add := func(kind, arn string) {
		can("iam:Attach"+kind+"Policy", arn)
		can("iam:Put"+kind+"Policy", arn)
	}
	add(map[string]string{"user": "User", "role": "Role", "group": "Group"}[t.kind], t.arn)
	for _, g := range t.groups {
		add("Group", g)
	}
	for _, arn := range ownPolicies(t) {
		can("iam:CreatePolicyVersion", arn)
		if versions := t.ownPolicies[arn]; versions == nil || hasBroaderVersion(t, versions) {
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

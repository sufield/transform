package iam

import (
	"maps"
	"slices"
	"strings"
)

// everything is what a user or role may do once someone can add a policy to it.
var everything = policy{Doc: document{Statement: []statement{{Effect: effectAllow, Action: strs{"*"}, Resource: strs{"*"}}}}}

// maxJoins limits how many mixes of groups a user is put in. Above it, the user
// may do everything, so a gap never reads as safe.
const maxJoins = 32

// permits says whether someone may do action, which changes resource, on it.
type permits func(action, resource string) bool

// actsAs returns the users and roles that a principal can come to act as, itself
// too, until it has every role that the account may change. own is what the
// principal was on the way to what it is now, the last one.
// Whoever it can act as helps with the next one: a key or password of a user, a
// role that it assumes, passes to a service or changes the trust policy of, a
// policy added, a block removed, a user put in a group.
func (a *account) actsAs(own []principal) map[string][]principal {
	p := own[len(own)-1]
	as, order := map[string][]principal{p.arn: own}, []string{p.arn}
	missing := func(role string) bool { return as[role] == nil && !protected(role) }
	for before := 0; slices.ContainsFunc(a.roles, missing); {
		var all, writers []principal
		for _, arn := range order {
			all = append(all, as[arn]...)
		}
		if len(all) == before {
			break
		}
		before = len(all)
		for _, q := range all {
			if changesIAM(q) {
				writers = append(writers, q)
			}
		}
		for _, arn := range slices.Clone(order) {
			for i, q := range as[arn] {
				for _, next := range a.takes(q, i == 0 && arn != p.arn) {
					if as[next] == nil {
						as[next] = []principal{a.principals[next]}
						order = append(order, next)
					}
				}
			}
		}
		if len(writers) == 0 {
			continue
		}
		can := func(action, resource string) bool {
			return anyMay(writers, action, resource, a.now)
		}
		joins := slices.DeleteFunc(slices.Clone(a.groups), func(g string) bool { return !can("iam:AddUserToGroup", g) })
		for _, arn := range order {
			if arn != p.arn {
				as[arn] = a.become(a.principals[arn], joins, can, can)
				continue
			}
			// What p can take off by itself makes another own state of it.
			others := func(action, resource string) bool {
				return can(action, resource) && !anyMay(own, action, resource, a.now)
			}
			as[arn] = slices.Concat(own, a.become(p, joins, can, others)[1:])
		}
	}
	return as
}

// become returns t and what others can make of it: who adds policies to it or
// puts it in groups, and who removes its blocks. The more they may do, the longer
// the list: actsAs relies on that.
func (a *account) become(t principal, joins []string, add, remove permits) []principal {
	from := []principal{t}
	for _, g := range joins {
		if t.kind != "user" || slices.Contains(t.groups, g) {
			continue
		}
		if len(from) >= maxJoins {
			from = append(from, withPolicy(t, everything))
			break
		}
		for _, q := range from {
			from = append(from, q.join(a.principals[g]))
		}
	}
	for _, q := range from {
		if len(canRaise(add, q)) > 0 { // itself, or through a group that it is in by then
			from = append(from, withPolicy(q, everything))
		}
	}
	var out []principal
	for _, q := range from {
		for _, s := range states(q, true, func(_ principal, action, resource string) bool { return remove(action, resource) }) {
			out = append(out, s.principal)
		}
	}
	return out
}

func withPolicy(t principal, pol policy) principal {
	t.policies = append(slices.Clip(t.policies), pol)
	return t
}

// join returns the user t as a member of g too.
func (t principal) join(g principal) principal {
	t.policies = slices.Clone(t.policies)
	for _, pol := range g.policies {
		pol.group = g.arn
		t.policies = append(t.policies, pol)
	}
	t.groups = append(slices.Clip(t.groups), g.arn)
	own := maps.Clone(g.ownPolicies)
	if own == nil {
		own = map[string][]policyVersion{}
	}
	maps.Copy(own, t.ownPolicies)
	t.ownPolicies = own
	return t
}

// writes are the actions that add a policy to a user or role, or remove a block.
var writes = strings.Fields(`iam:AddUserToGroup iam:RemoveUserFromGroup iam:CreatePolicyVersion iam:SetDefaultPolicyVersion
	iam:AttachUserPolicy iam:PutUserPolicy iam:DetachUserPolicy iam:DeleteUserPolicy iam:DeleteUserPermissionsBoundary iam:PutUserPermissionsBoundary
	iam:AttachRolePolicy iam:PutRolePolicy iam:DetachRolePolicy iam:DeleteRolePolicy iam:DeleteRolePermissionsBoundary iam:PutRolePermissionsBoundary
	iam:AttachGroupPolicy iam:PutGroupPolicy iam:DetachGroupPolicy iam:DeleteGroupPolicy`)

// changesIAM reports whether an Allow of q has one of writes: who has none is
// left out early.
func changesIAM(q principal) bool {
	return slices.ContainsFunc(q.policies, func(pol policy) bool {
		return slices.ContainsFunc(pol.Doc.Statement, func(s statement) bool {
			return s.Effect == effectAllow && slices.ContainsFunc(writes, func(action string) bool { _, ok := s.Allows(action); return ok })
		})
	})
}

// takes lists the users and roles that q can act as in one step, by the paths of
// the catalog. A role counts too if nothing here can tell: one that q may pass
// and that trusts a service without a path, or whose trust policy has a
// NotPrincipal or a session of q. captured says that q is as in the snapshot.
func (a *account) takes(q principal, captured bool) []string {
	if out, ok := a.taken[q.arn]; ok && captured {
		return out
	}
	out := targetSet(assumeRole(q, a))
	reach := func(actions, candidates []string) {
		out = append(out, targetSet(evaluate(q, actions, candidates, nil, "", false, a.now))...)
	}
	for _, path := range a.paths {
		switch {
		case path.Target == "service_resource":
			check, probe := latentCheck(a.id, path.Target, path, q)
			if evaluate(q, path.Actions, nil, check, probe, false, a.now) != nil {
				out = append(out, a.trustedBy[serviceOf(path)]...)
			}
		case path.Compare && slices.Contains([]string{"other_user", "role", "service_role"}, path.Target):
			reach(path.Actions, resolvers[path.Target](a, q, path))
		}
	}
	for service, roles := range a.trustedBy {
		if !slices.ContainsFunc(a.paths, func(p Path) bool { return serviceOf(p) == service }) {
			reach([]string{"iam:PassRole"}, roles)
		}
	}
	session := partition(q.arn) + "sts::" + a.id + ":assumed-role/" + q.name + "/"
	for _, r := range a.roleTrust {
		for _, s := range r.trust.Statement {
			if _, ok := s.Allows("sts:AssumeRole"); !ok || s.Effect != effectAllow {
				continue
			}
			if s.NotPrincipal.Present || q.kind == "role" && slices.ContainsFunc(s.Principal.AWS, func(who string) bool { return strings.HasPrefix(who, session) }) {
				out = append(out, r.arn)
			}
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if captured {
		a.taken[q.arn] = out
	}
	return out
}

// serviceOf is the service whose role a path uses.
func serviceOf(p Path) string {
	if p.Service == "" && p.ResourcePrefix != "" {
		return strings.Split(p.ResourcePrefix, ":")[2] + ".amazonaws.com"
	}
	return p.Service
}

package iam

import (
	"cmp"
	"slices"
	"sync"
)

// ownState is a principal without some of its own blocks, which it can remove
// itself. The first one is the principal as captured.
type ownState struct {
	state
	shown principal                    // for the evidence: see in
	gives func(target string) []string // see gives; for a user that gives nothing by itself, see joins
	acts  func() cast                  // see actsAs
	makes func() cast                  // the same without raising: who may create a target
	alone func() outcome               // where its own permissions lead without a path
	teams func() []principal           // see teams
	all   []principal                  // what it was on the way, and what it is
	joins func() []string              // see joins, for a new user
}

// ownStates lists p and what it can become by removing its own blocks. Without
// removing it is only p.
func (a *account) ownStates(p principal, removing bool) []ownState {
	all := states(p, false, func(now principal, action, resource string) bool {
		return removing && may(now, action, resource, a.now)
	})
	out := make([]ownState, len(all))
	for i, s := range all {
		var way []principal
		for _, j := range s.before {
			way = append(way, all[j].principal)
		}
		way = append(way, s.principal)
		now := ownState{state: s, shown: p.in(s.at, true), gives: gives(way, a), all: way,
			acts:  sync.OnceValue(func() cast { return a.actsAs(way, true) }),
			makes: sync.OnceValue(func() cast { return a.actsAs(way, false) }),
			alone: sync.OnceValue(func() outcome {
				if slices.ContainsFunc(way, func(q principal) bool { return isAdmin(q, a.now) }) {
					return outcome{level: admin}
				}
				return a.levelOf(a.spread(nil, way, true, true))
			})}
		now.teams = sync.OnceValue(func() []principal { return a.teams(now) })
		out[i] = now
		out[i].joins = sync.OnceValue(func() []string { return a.joins(now, principal{kind: "user"}) })
		joined := map[string][]string{}
		out[i].gives = func(target string) []string {
			why := now.gives(target)
			if t := a.principals[target]; len(why) == 0 && t.kind == "user" && target != p.arn {
				if _, known := joined[target]; !known {
					joined[target] = a.joins(now, t)
				}
				why = joined[target]
			}
			return why
		}
	}
	return out
}

// open returns the grants of the targets that open a path in at least one state,
// and permission_delta: what they give and, if the path isn't open as captured,
// the removals that open it. An action that a state allows still counts after the
// next removal: the principal has done it by then.
//
// If the search reaches the bound, the path is open and the evidence says so, with
// what was found before. whole is false if own hasn't all states for that reason.
func (a *account) open(p principal, own []ownState, whole bool, target string, path Path) (grants []Grant, delta []string, to outcome) {
	var news []made
	var ends []string // the targets
	sure := false     // one of them has full access
	var created []Grant
	done := a.within(func() {
		made := make([]bool, len(own))                                           // by state: it has a new target, or had one before
		reached, found := make([][]string, len(own)), make([][]string, len(own)) // by state; "" is a grant without a target
		for i, s := range own {
			if g := a.grants(s, target, path, nil); len(g) > 0 {
				if reached[i] = targetSet(g); reached[i] == nil {
					reached[i] = []string{""}
				}
				if path.Compare && target != "group" { // sure to give more, whatever comes after
					sure = sure || slices.ContainsFunc(reached[i], func(t string) bool { return a.admins[t] })
				}
			}
			way := append(slices.Clip(s.before), i)
			if made[i] = slices.ContainsFunc(s.before, func(j int) bool { return made[j] }); path.Create != "" && !made[i] {
				n, g, how := a.openNew(s, own, way, path)
				news = append(news, n...)
				if made[i] = g != nil; made[i] {
					created = mergeGrants(created, g)
					delta = slices.Concat(delta, s.ways, how)
				}
			}
			for _, j := range way {
				found[i] = union(found[i], reached[j])
			}
			a.now.spend(len(way) * len(found[i]))
			found[i] = slices.DeleteFunc(found[i], func(t string) bool {
				return slices.ContainsFunc(s.before, func(j int) bool { _, ok := slices.BinarySearch(found[j], t); return ok }) ||
					path.Compare && len(s.gives(t)) == 0 || path.Usable && t != "" && s.acts().as[t] == nil
			})
			fresh := found[i] // not open before
			ends = union(ends, fresh)
			if len(fresh) == 0 {
				continue
			}
			for _, j := range way {
				grants = mergeGrants(grants, a.grants(own[j], target, path, fresh))
			}
			delta = append(delta, s.ways...)
			if path.Compare {
				for _, t := range fresh {
					delta = append(delta, s.gives(t)...)
				}
			}
		}
	})
	if created != nil { // the latent form says that none exists: the new one says it better
		grants = slices.DeleteFunc(grants, func(g Grant) bool { return g.Latent != "" })
	}
	grants = mergeGrants(grants, created)
	if done = done && whole; !done {
		known := own
		if !whole {
			known = nil
		}
		grants = settle(grants, a.unsettled(p, known, target, path))
	}
	if len(grants) > 0 {
		if to = (outcome{level: admin, changes: true}); !sure {
			to = a.follow(own, target, path, ends, news)
		}
		if !done {
			to.level = max(to.level, unknown)
		}
	}
	return grants, union(delta, nil), to
}

// grants returns the grants of a path in one state, with only these targets if
// there are any.
func (a *account) grants(s ownState, target string, path Path, only []string) []Grant {
	left := func(t string) bool { _, ok := slices.BinarySearch(only, t); return only != nil && !ok }
	if target == "trusting_role" {
		grants := slices.DeleteFunc(assumeRole(s.principal, a), func(g Grant) bool { return left(g.Targets[0]) })
		if s.ways != nil {
			may := targetSet(grants)
			grants = slices.DeleteFunc(assumeRole(s.shown, a), func(g Grant) bool { _, ok := slices.BinarySearch(may, g.Targets[0]); return !ok })
		}
		return grants
	}
	if slices.ContainsFunc(path.Actions, func(action string) bool { return !names(s.principal, action) }) {
		return nil // as for most
	}
	candidates := slices.Clone(resolvers[target](a, s.principal, path))
	a.now.spend(len(candidates))
	check, probe := latentCheck(a.id, target, path, s.principal)
	if path.Compare || len(candidates) > 0 || target == "role" && len(a.roles) > 0 { // it has roles, although AWS protects them all
		check = nil
	}
	candidates = slices.DeleteFunc(candidates, left)
	return s.evaluate(path.Actions, candidates, check, probe, path.SameTarget, a.now)
}

// evaluate is evaluate for the principal in this state, with the statements as
// captured.
func (s ownState) evaluate(actions, candidates []string, latent func(statement) (string, []string), probe string, sameTarget bool, now clock) []Grant {
	grants := evaluate(s.principal, actions, candidates, latent, probe, sameTarget, now)
	if s.ways != nil && len(grants) > 0 {
		grants = evaluate(s.shown, actions, targetSet(grants), latent, probe, sameTarget, now)
	}
	return grants
}

// mergeGrants adds the grants of b to a. The same statement and action is one
// grant, with the targets and undecided conditions of both.
func mergeGrants(a, b []Grant) []Grant {
	if a == nil {
		return b
	}
	for _, g := range b {
		i := slices.IndexFunc(a, func(o Grant) bool {
			return o.Policy == g.Policy && o.StatementIndex == g.StatementIndex && o.Action == g.Action
		})
		if i < 0 {
			a = append(a, g)
			continue
		}
		a[i].Targets = union(a[i].Targets, g.Targets)
		a[i].Latent = cmp.Or(a[i].Latent, g.Latent)
		a[i].UndecidedConditions = union(a[i].UndecidedConditions, g.UndecidedConditions)
	}
	return a
}

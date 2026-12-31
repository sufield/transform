package iam

import (
	"cmp"
	"slices"
	"time"
)

// maxSteps limits the search in one account. A step is about one statement that is
// compared with one action or resource. It counts steps and not time, so that the
// same snapshot always gives the same observation.
const maxSteps = 60_000_000

// notWorkedOut is in the evidence of a path that counts as open because the
// search for it reached the bound.
const notWorkedOut = "not worked out fully, so it counts as open: it takes too many steps to try all that the principal could do in this account"

// clock is the capture time, and the steps that the search may still take. One
// without meter doesn't count.
type clock struct {
	time.Time
	*meter
	strict bool // what can't be decided counts as not allowed, instead of allowed: see surely
}

type meter struct {
	left            int
	keep            int // for the searches after this one
	searches, share int // see within: how many are left, and the steps that each has at least
}

// reachedBound ends a search: see within.
type reachedBound struct{}

func (c clock) spend(steps int) {
	if c.meter == nil {
		return
	}
	if c.left -= steps; c.left < c.keep {
		panic(reachedBound{})
	}
}

// within runs one search and reports whether it ended before the bound. Half of all
// steps are for whoever needs them first. The other half is shared equally, so
// that one principal can't take all.
func (a *account) within(search func()) (done bool) {
	a.now.searches--
	a.now.keep = a.now.searches * a.now.share
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(reachedBound); !ok {
				panic(r)
			}
			a.now.left = max(a.now.left, a.now.keep)
		}
	}()
	search()
	return true
}

// unsettled returns the grants of a path that wasn't worked out: nil only if it is
// surely closed. That takes no search: an action has no Allow, or something that p
// can't remove blocks it everywhere. own is empty if that wasn't worked out either.
func (a *account) unsettled(p principal, own []ownState, target string, path Path) []Grant {
	quick := *a
	quick.now.meter = nil
	if len(own) == 0 {
		own = []ownState{{state: state{principal: withoutDeny(p)}, shown: withoutDeny(p)}}
	}
	var out []Grant
	for _, s := range own {
		if target == "trusting_role" { // a trust policy that names p needs no Allow of p
			quick.roleTrust = a.trustNames[p.arn]
			named := assumeRole(s.principal, &quick)
			for i := range named {
				named[i].Targets, named[i].Latent = nil, notWorkedOut
			}
			out = mergeGrants(out, named)
		} else if check, _ := latentCheck(a.id, target, path, p); check == nil && path.Create == "" && len(resolvers[target](&quick, s.principal, path)) == 0 {
			continue
		}
		if anywhere(s.principal, path.Actions, quick.now) != nil {
			out = mergeGrants(out, anywhere(s.shown, path.Actions, quick.now))
		}
	}
	return out
}

// anywhere returns the grants of actions on whatever resource. A block that leaves
// a resource free doesn't count.
func anywhere(p principal, actions []string, now clock) []Grant {
	if p.boundary != nil {
		limit := principal{policies: []policy{{Doc: *p.boundary}}}
		if slices.ContainsFunc(actions, func(action string) bool { return !names(limit, action) }) {
			return nil
		}
		p.boundary = nil
	}
	p.policies = slices.Clone(p.policies)
	for i, pol := range p.policies {
		p.policies[i].Doc.Statement = slices.Clone(pol.Doc.Statement)
		for j, s := range pol.Doc.Statement {
			if s.Effect == effectDeny && len(s.NotResource) > 0 {
				p.policies[i].Doc.Statement[j] = statement{} // applies to nothing, and the others keep their places
			}
		}
	}
	return evaluate(p, actions, nil, func(statement) (string, []string) { return notWorkedOut, nil }, "\x00any", false, now)
}

// settle returns the grants found before the bound with those of unsettled.
func settle(found, unsettled []Grant) []Grant {
	for i, g := range found {
		if g.Latent != "" {
			found[i].Latent += "; " + notWorkedOut
		}
	}
	return mergeGrants(found, unsettled)
}

// weight is the number of steps that it takes to compare a statement's actions.
func weight(s statement) int { return 1 + len(s.Action) + len(s.NotAction) }

// weigh is weight for all statements of these principals.
func weigh(who ...principal) (steps int) {
	for _, p := range who {
		steps++
		for _, pol := range p.policies {
			for _, s := range pol.Doc.Statement {
				steps += weight(s)
			}
		}
		if p.boundary != nil {
			for _, s := range p.boundary.Statement {
				steps += weight(s)
			}
		}
	}
	return steps
}

// bound sets the number of steps for a number of searches; 0 is maxSteps.
func (a *account) bound(steps, searches int) {
	steps = cmp.Or(steps, maxSteps)
	a.now.meter = &meter{left: steps, searches: searches, share: steps / 2 / max(searches, 1)}
}

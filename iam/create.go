package iam

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// need is one thing that must be allowed on the ARN of a new user, role or
// group: one of who may do one of actions.
type need struct {
	who     []principal
	actions []string
}

func (n need) met(arn string, now time.Time) bool {
	return slices.ContainsFunc(n.actions, func(action string) bool { return anyMay(n.who, action, arn, now) })
}

// raise is the need to give a new user, role or group any permission.
func raise(who []principal, kind string) need {
	return need{who, []string{"iam:Attach" + kinds[kind] + "Policy", "iam:Put" + kinds[kind] + "Policy"}}
}

// creators are the ones of who that have an Allow for iam:Create<kind>, with the
// Conditions of that call decided as far as they can be.
func creators(who []principal, kind string) need {
	action := "iam:Create" + kinds[kind]
	n := need{actions: []string{action}}
	for _, p := range who {
		if names(p, action) {
			n.who = append(n.who, withoutAbsentKeys(p, action))
		}
	}
	return n
}

// names reports whether an Allow of p has action, on whatever resource.
func names(p principal, action string) bool {
	return slices.ContainsFunc(p.policies, func(pol policy) bool {
		return slices.ContainsFunc(pol.Doc.Statement, func(s statement) bool {
			_, ok := s.Allows(action)
			return ok && s.Effect == effectAllow
		})
	})
}

// createKeys are the condition keys of IAM that each create action has, by
// https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html
// (https://servicereference.us-east-1.amazonaws.com/v1/iam/iam.json, read 2026-12-31).
// None of them has iam:PolicyARN or iam:PassedToService.
var createKeys = map[string][]string{
	"iam:CreateUser":  {"iam:permissionsboundary"},
	"iam:CreateRole":  {"iam:permissionsboundary", "iam:requestsigninsessionduration", "iam:roletemplatearn"},
	"iam:CreateGroup": nil,
}

// withoutAbsentKeys returns p for a create action: a Condition on a key of IAM
// that the action never has is decided. By AWS's rule it is false, or true for an
// operator that is negated, ends in IfExists or starts with ForAllValues
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
// Any other Condition stays.
func withoutAbsentKeys(p principal, action string) principal {
	settle := func(d document) document {
		d.Statement = slices.Clone(d.Statement)
		for i, s := range d.Statement {
			if _, ok := s.Allows(action); !ok {
				continue
			}
			left := condition{}
			for op, body := range s.Condition {
				var keys map[string]conditionValues
				if json.Unmarshal(body, &keys) != nil {
					left[op] = body
					continue
				}
				for key, values := range keys {
					low := strings.ToLower(key)
					if !strings.HasPrefix(low, "iam:") || slices.Contains(createKeys[action], low) {
						continue
					}
					if !trueWithoutKey(strings.ToLower(op), values) {
						d.Statement[i] = statement{} // applies to nothing, and the others keep their places
					}
					delete(keys, key)
				}
				if len(keys) > 0 {
					left[op], _ = json.Marshal(keys) // it was JSON before
				}
			}
			if d.Statement[i].Effect != "" {
				d.Statement[i].Condition = left
			}
		}
		return d
	}
	p.policies = slices.Clone(p.policies)
	for i := range p.policies {
		p.policies[i].Doc = settle(p.policies[i].Doc)
	}
	if p.boundary != nil {
		b := settle(*p.boundary)
		p.boundary = &b
	}
	return p
}

// trueWithoutKey reports whether a condition operator holds if the request
// doesn't have the key.
func trueWithoutKey(op string, values conditionValues) bool {
	if op == "null" {
		return slices.ContainsFunc(values, func(v any) bool { return strings.EqualFold(fmt.Sprint(v), "true") })
	}
	if strings.HasPrefix(op, "foranyvalue:") {
		return false
	}
	return strings.HasPrefix(op, "forallvalues:") || strings.HasSuffix(op, "ifexists") || strings.Contains(op, "not")
}

// maxNames limits how many beginnings of a name newName tries. Above it, there
// may be one, so a gap never reads as safe.
const maxNames = 5000

// iamName is what AWS takes as the name of a user, role or group, without its path.
var iamName = regexp.MustCompile(`^[\w+=,.@-]+$`)

// newName returns the ARN of a user, role or group that isn't in the snapshot
// and on which all needs are met, or "" if there is none. It ends in * if
// maxNames was too few to tell.
//
// Only the Resource patterns of the needs' statements tell names apart. So it
// adds one character at a time: one that a pattern has next, or one that none
// has, which stands for all others. Two beginnings that are at the same places
// of the same patterns go on alike, so one of them is enough.
func (a *account) newName(kind string, needs ...need) string {
	var patterns []string
	place := map[string]int{}
	allows := make([]map[int]bool, len(needs)) // the patterns of each need's Allows; nil: a NotResource, which has no end
	for i, n := range needs {
		allows[i] = map[int]bool{}
		any := false
		for _, p := range n.who {
			for _, s := range about(p, n.actions) {
				list, not := s.Resource, len(s.NotResource) > 0
				if not {
					list = s.NotResource
				}
				for _, pat := range list {
					read, _, ok := readVariables(s, p, pat)
					if !ok {
						continue
					}
					at, known := place[read]
					if !known {
						at = len(patterns)
						place[read] = at
						patterns = append(patterns, read)
					}
					if s.Effect == effectAllow && allows[i] != nil {
						allows[i][at] = true
					}
				}
				if s.Effect == effectAllow && not {
					allows[i] = nil
				}
				any = any || s.Effect == effectAllow
			}
		}
		if !any {
			return ""
		}
	}
	ok := func(arn string) bool {
		return iamName.MatchString(arn[strings.LastIndex(arn, "/")+1:]) && !a.inUse[nameKey(arn)] &&
			!slices.ContainsFunc(needs, func(n need) bool { return !n.met(arn, a.now) })
	}

	type spot struct{ pattern, at int } // what comes next in a pattern
	var enter func(to []spot, s spot) []spot
	enter = func(to []spot, s spot) []spot {
		if slices.Contains(to, s) {
			return to
		}
		if to = append(to, s); s.at < len(patterns[s.pattern]) && patterns[s.pattern][s.at] == '*' {
			to = enter(to, spot{s.pattern, s.at + 1})
		}
		return to
	}
	step := func(from []spot, c byte) (to []spot) {
		for _, s := range from {
			if s.at == len(patterns[s.pattern]) {
				continue
			}
			switch p := patterns[s.pattern][s.at]; p {
			case '*':
				to = enter(to, s)
			case '?', c:
				to = enter(to, spot{s.pattern, s.at + 1})
			}
		}
		return to
	}
	// hopeless: no Allow of a need can match any more.
	hopeless := func(spots []spot) bool {
		return slices.ContainsFunc(allows, func(of map[int]bool) bool {
			return of != nil && !slices.ContainsFunc(spots, func(s spot) bool { return of[s.pattern] })
		})
	}
	type start struct {
		arn   string
		spots []spot
	}
	head := a.arnOf + kind + "/"
	first := start{arn: head}
	for i := range patterns {
		first.spots = enter(first.spots, spot{i, 0})
	}
	for i := range len(head) {
		first.spots = step(first.spots, head[i])
	}
	seen := map[string]bool{}
	for next := []start{first}; len(next) > 0; next = next[1:] {
		here := next[0]
		var chars []byte
		for _, s := range here.spots {
			if s.at < len(patterns[s.pattern]) {
				if c := patterns[s.pattern][s.at]; c == '/' || iamName.Match([]byte{c}) {
					chars = append(chars, c)
				}
			}
		}
		slices.Sort(chars)
		chars = slices.Compact(chars)
		for _, c := range []byte("abcdefghijklmnopqrstuvwxyz0123456789") {
			if !slices.Contains(chars, c) {
				chars = append([]byte{c}, chars...)
				break
			}
		}
		for _, c := range chars {
			to := start{here.arn + string(c), step(here.spots, c)}
			key := fmt.Sprint(c == '/', to.spots)
			if seen[key] || hopeless(to.spots) {
				continue
			}
			if ok(to.arn) {
				dir, name := to.arn[:strings.LastIndex(to.arn, "/")+1], to.arn[strings.LastIndex(to.arn, "/")+1:]
				for _, nicer := range []string{"new", name + "new", "new" + name} {
					if ok(dir + nicer) {
						return dir + nicer
					}
				}
				return to.arn
			}
			if !a.inUse[nameKey(to.arn)] { // else a longer one may do
				seen[key] = true
			}
			next = append(next, to)
		}
		if len(seen) > maxNames {
			return head + "*"
		}
	}
	return ""
}

// about lists the statements about one of actions in p's policies and boundary.
// Those of the boundary count as no Allow of p.
func about(p principal, actions []string) []statement {
	var out []statement
	add := func(d document, boundary bool) {
		for _, s := range d.Statement {
			if slices.ContainsFunc(actions, func(action string) bool { _, ok := s.Allows(action); return ok }) {
				if boundary {
					s.Effect = effectDeny
				}
				out = append(out, s)
			}
		}
	}
	for _, pol := range p.policies {
		add(pol.Doc, false)
	}
	if p.boundary != nil {
		add(*p.boundary, true)
	}
	return out
}

// nameKey is an ARN's kind and name, which AWS allows once, whatever the path
// and case (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html).
func nameKey(arn string) string {
	kind, name, _ := strings.Cut(arn[strings.LastIndex(arn, ":")+1:], "/")
	return kind + "/" + strings.ToLower(name[strings.LastIndex(name, "/")+1:])
}

// openNew returns the grants of a path of s that reach a user, role or group that
// doesn't exist yet, and permission_delta: how it is made, and what gives it more
// access than the principal has. Whoever the principal can act as may create it,
// but nobody whom it has to give that permission first: the path that does so is
// open. The rest is as for a target that exists.
func (a *account) openNew(s ownState, own []ownState, way []int, path Path) (grants []Grant, delta []string) {
	kind := strings.ToLower(strings.TrimPrefix(path.Create, "iam:Create"))
	bound := path.Actions[:1] // the actions on the new target itself
	if path.SameTarget {
		bound = path.Actions
	}
	for _, j := range way {
		q := own[j]
		if slices.ContainsFunc(path.Actions, func(action string) bool { return !names(q.principal, action) }) {
			continue
		}
		var needs []need
		for _, action := range bound {
			needs = append(needs, need{[]principal{q.principal}, []string{action}})
		}
		var more []string // what gives the new one more access, but for a policy of its own
		found := made{}
		if path.Compare {
			found = a.make(s, kind, append(slices.Clip(needs), raise(s.all, kind))...)
			if found.arn == "" && kind == "user" {
				if more = s.joins(); more == nil {
					continue
				}
			}
		}
		if found.arn == "" && (!path.Compare || more != nil) {
			found = a.make(s, kind, needs...)
		}
		if found.arn == "" {
			continue
		}
		undecided := found.undecided
		if path.Compare && more == nil {
			on := principal{arn: found.arn, kind: kind}
			more = canRaise(func(action, resource string) bool { return anyMay(s.all, action, resource, a.now) }, on)
			undecided = union(undecided, a.undecided(raise(s.all, kind), found.arn))
		}
		g := a.reachNew(q, path, found.arn)
		for i := range g {
			if len(g[i].Targets) == 0 && g[i].Latent == "" {
				continue // of an action on something else
			}
			g[i].Targets, g[i].Latent = nil, "can reach a new "+kind+", such as "+found.arn+", which doesn't exist yet"
			g[i].UndecidedConditions = union(g[i].UndecidedConditions, undecided)
		}
		if g != nil {
			grants = mergeGrants(grants, g)
			delta = slices.Concat(delta, []string{found.how}, more)
		}
	}
	return grants, delta
}

// reachNew returns the grants of the path in one state on a new ARN.
func (a *account) reachNew(s ownState, path Path, arn string) []Grant {
	if !strings.HasSuffix(arn, "*") {
		return s.evaluate(path.Actions, []string{arn}, nil, "", path.SameTarget, a.now)
	}
	// newName couldn't tell: what blocks some names doesn't block all.
	s.principal, s.shown = withoutDeny(s.principal), withoutDeny(s.shown)
	head := strings.TrimSuffix(arn, "*")
	return s.evaluate(path.Actions, nil, func(st statement) (string, []string) {
		if len(st.NotResource) == 0 && !slices.ContainsFunc(st.Resource, func(pat string) bool { return couldReachType(pat, head) }) {
			return "", nil
		}
		return "unsettled", nil
	}, head+"\x00any", path.SameTarget, a.now)
}

func withoutDeny(p principal) principal {
	p.policies, p.boundary = slices.Clone(p.policies), nil
	for i := range p.policies {
		p.policies[i].Doc = versionOf(p.policies[i].Doc, nil, noDeny)
	}
	return p
}

// made is a user, role or group that can be made.
type made struct {
	arn, how  string
	undecided []string // the Conditions of making it
}

// make returns a new user, role or group on which needs are met and that the
// principal can create in state s, itself or as somebody else.
func (a *account) make(s ownState, kind string, needs ...need) made {
	if a.newName(kind, needs...) == "" {
		return made{} // whoever creates it
	}
	does := map[string]string{"user": "a user without policies", "group": "a group without policies", "role": "a role that trusts whom the principal wants"}[kind]
	action := "iam:Create" + kinds[kind]
	by := func(who []principal) (string, need) {
		c := creators(who, kind)
		return a.newName(kind, append(slices.Clip(needs), c)...), c
	}
	line := func(who, arn string, c need) made {
		conditions := a.undecided(c, arn)
		how := who + " can " + action + " on " + arn + ", which makes " + does
		if len(conditions) > 0 {
			var bare []string
			for _, u := range conditions {
				bare = append(bare, strings.TrimPrefix(u, action+" "))
			}
			how += " (undecided: " + strings.Join(bare, ", ") + ")"
		}
		return made{arn, how, conditions}
	}
	if arn, c := by(s.all); arn != "" {
		return line("the principal", arn, c)
	}
	others := s.makes()
	isNew := func(arn string) int { return strings.Compare(arn, a.principals[arn].arn) } // 0 or 1
	order := slices.SortedFunc(maps.Keys(others), func(x, y string) int {                // a new one comes last
		return cmp.Or(isNew(x)-isNew(y), strings.Compare(x, y))
	})
	for _, who := range order {
		arn, c := by(others[who])
		switch {
		case arn == "":
		case who == s.arn:
			return line("the principal, once it is in another group or a block is off it,", arn, c)
		case isNew(who) > 0:
			return line("the principal can act as a new user, such as "+who+", which", arn, c)
		default:
			return line("the principal can act as "+who+", which", arn, c)
		}
	}
	return made{}
}

// undecided returns the Conditions that decide whether n is met on arn, each
// after its action: of the way that has the fewest.
func (a *account) undecided(n need, arn string) []string {
	var best []string
	first := true
	for _, p := range n.who {
		for _, action := range n.actions {
			for _, g := range evaluate(p, []string{action}, []string{arn}, nil, "", false, a.now) {
				if first || len(g.UndecidedConditions) < len(best) {
					first, best = false, nil
					for _, u := range g.UndecidedConditions {
						best = append(best, action+" "+u)
					}
				}
			}
		}
	}
	return best
}

// joins says what a user t gets from the groups that the principal can put it in,
// and that the principal doesn't have: also from a new group. It is nil if there is
// nothing. t without an ARN is a new user.
func (a *account) joins(s ownState, t principal) []string {
	var why []string
	p := s.all[0] // more access is more than it has as captured
	may := func(action, resource string) bool { return anyMay(s.all, action, resource, a.now) }
	allows := func(q principal) []string { return allowsMore(p, q, a.now) }
	join := func(g string) string {
		return "the principal can iam:AddUserToGroup on " + g + ", which gives " + cmp.Or(t.arn, "the new user") + " more access"
	}
	for _, arn := range a.groups {
		if slices.Contains(t.groups, arn) || !may("iam:AddUserToGroup", arn) {
			continue
		}
		g := a.principals[arn]
		in, blocked := t.join(g), g // whose blocks count: those of a new user are the group's
		if t.arn != "" {
			blocked = in
		}
		more := slices.Concat(allows(in), canRaise(may, g))
		for _, lines := range unblock(may, in, blocked, allows) {
			more = append(more, lines...)
		}
		if len(more) > 0 {
			why = slices.Concat(why, []string{join(arn)}, more)
		}
	}
	if g := a.make(s, "group", need{s.all, []string{"iam:AddUserToGroup"}}, raise(s.all, "group")); g.arn != "" {
		why = slices.Concat(why, []string{g.how, join(g.arn)}, canRaise(may, principal{arn: g.arn, kind: "group"}))
	}
	return why
}

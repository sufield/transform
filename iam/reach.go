package iam

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
)

// level is the most that a principal can reach through a path. A higher one wins:
// what the snapshot can't tell may be admin, but isn't shown as that.
type level int

const (
	limited level = iota
	sensitive
	unknown
	admin
)

func (l level) String() string { return [...]string{"limited", "sensitive", "unknown", "admin"}[l] }

//go:embed sensitive.json
var sensitiveJSON []byte

// sensitiveList is sensitive.json.
type sensitiveList struct {
	Actions, Opens, Destroys, Guards map[string]string
	On                               map[string][]string
	data                             []string // those that read and then those that open, sorted
	all                              []string // also those that destroy or remove a guard
}

var sensitiveActions = sync.OnceValue(func() (list sensitiveList) {
	if err := json.Unmarshal(sensitiveJSON, &list); err != nil {
		panic(err) // it is embedded, and a test reads it
	}
	list.data = slices.Concat(slices.Sorted(maps.Keys(list.Actions)), slices.Sorted(maps.Keys(list.Opens)))
	list.all = slices.Concat(list.data, slices.Sorted(maps.Keys(list.Destroys)), slices.Sorted(maps.Keys(list.Guards)))
	return list
})

// end is someone that a path leads to: a user or role as the path leaves it, with
// what the principal can make of it, or the principal itself with what it gets.
type end struct {
	is       []principal
	captured bool // the first one is as in the snapshot
	own      bool // the states of a principal: see actsAs
}

// ends collects where one path leads.
type ends struct {
	list    []end
	unknown bool // a part of it isn't in the snapshot
	admin   bool // one of them has full access: most of them
}

// lead adds what s gets through the path on an existing target; "" is one that
// doesn't exist yet and that only the latent form names.
func (a *account) lead(to *ends, s ownState, target string, path Path, t string) {
	if to.admin {
		return // no other target gives more
	}
	add := func(e end) { a.add(to, e) }
	may := func(action, resource string) bool { return anyMay(s.all, action, resource, a.now) }
	never := func(string, string) bool { return false }
	it := a.principals[t]
	switch {
	case target == "service_resource":
		to.unknown = true
	case target == "own_policy_versions":
		for _, v := range s.ownPolicies[t] {
			if v.isDefault {
				continue
			}
			q := onlyDeny(s.principal)
			q.policies = slices.DeleteFunc(q.policies, func(pol policy) bool { return pol.Source == t })
			add(end{is: []principal{withPolicy(q, policy{Doc: v.doc})}})
		}
	case strings.HasPrefix(target, "own_") || t == s.arn: // a path that adds a policy to the principal
		add(end{is: []principal{withPolicy(s.principal, everything)}})
	case !path.Compare:
		if t == "" {
			it = principal{arn: a.arnOf + "user/new", kind: "user"}
		}
		if it = withPolicy(it, everything); isAdmin(it, a.now) {
			to.admin = true // as most
			return
		}
		add(end{is: a.become(it, nil, never, may)})
	case it.kind == "group":
		add(end{is: a.become(a.joinedTo(s, it), nil, never, may)})
	default:
		add(end{is: a.become(it, s.teams(), may, may), captured: true})
	}
}

// leadNew is lead for a target that the principal makes.
func (a *account) leadNew(to *ends, s ownState, n made) {
	if to.admin {
		return
	}
	t := principal{arn: n.arn, kind: n.kind}
	if n.raised {
		t = withPolicy(t, everything)
		if n.kind != "group" {
			to.admin = true
			return
		}
	}
	if n.kind == "group" {
		t = a.joinedTo(s, t)
	}
	may := func(action, resource string) bool { return anyMay(s.all, action, resource, a.now) }
	a.add(to, end{is: a.become(t, s.teams(), may, may)})
}

func (a *account) add(to *ends, e end) {
	to.list = append(to.list, e)
	to.admin = to.admin || slices.ContainsFunc(e.is, func(q principal) bool { return isAdmin(q, a.now) })
}

// joinedTo is who joins g, with what only g gives. A role that adds others to a
// group reaches what a user there can.
func (a *account) joinedTo(s ownState, g principal) principal {
	if len(canRaise(func(action, resource string) bool { return anyMay(s.all, action, resource, a.now) }, g)) > 0 {
		g = withPolicy(g, everything)
	}
	if s.kind == "user" {
		return onlyDeny(s.principal).join(g)
	}
	return principal{arn: a.arnOf + "user/member", kind: "user"}.join(g)
}

// teams lists the groups that the principal can put a user in, with what it can
// make of each. A new one that it can give a policy stands for all new ones.
func (a *account) teams(s ownState) []principal {
	may := func(action, resource string) bool { return anyMay(s.all, action, resource, a.now) }
	var out []principal
	for _, arn := range a.groups {
		if g := a.principals[arn]; may("iam:AddUserToGroup", arn) {
			if len(canRaise(may, g)) > 0 {
				g = withPolicy(g, everything)
			}
			out = append(out, g)
		}
	}
	if g := a.make(s, "group", need{s.all, []string{"iam:AddUserToGroup"}}, raise(s.all, "group")); g.arn != "" {
		out = append(out, withPolicy(principal{arn: g.arn, kind: "group"}, everything))
	}
	return out
}

// onlyDeny is p without what it is allowed.
func onlyDeny(p principal) principal {
	p.policies = slices.Clone(p.policies)
	for i, pol := range p.policies {
		p.policies[i].Doc.Statement = slices.Clone(pol.Doc.Statement)
		for j, s := range pol.Doc.Statement {
			if s.Effect == effectAllow {
				p.policies[i].Doc.Statement[j] = statement{}
			}
		}
	}
	p.ownPolicies = nil
	return p
}

// outcome is where a path leads, and whether it leads to someone who can change
// others: that can be a step to more.
type outcome struct {
	level
	changes bool
	data    string // only by surely: who may read or open stored data, and by which action
}

// follow says the most that can be reached through a path along any chain, once
// the principal has done all that it can: targets has what is open, and news what
// it can make. The principal helps with its own permissions, unless those alone
// lead as far: then it doesn't need the path.
func (a *account) follow(own []ownState, target string, path Path, targets []string, news []made) (out outcome) {
	done := a.within(func() {
		for i, s := range own {
			if slices.ContainsFunc(own, func(o ownState) bool { return slices.Contains(o.before, i) }) {
				continue // it goes on
			}
			var to ends
			for _, n := range news {
				a.leadNew(&to, s, n)
			}
			for _, t := range targets {
				a.lead(&to, s, target, path, t)
			}
			if to.admin {
				out = outcome{level: admin, changes: true}
				return
			}
			if to.unknown {
				out.level = max(out.level, unknown)
			}
			if len(to.list) == 0 {
				continue
			}
			if a.now.strict { // before the search, which may reach the bound
				for _, e := range to.list {
					out.data = cmp.Or(out.data, a.data(e.is))
				}
				if out.data != "" {
					return
				}
			}
			c := a.spread(to.list, nil, true, true)
			by := a.levelOf(c)
			out.changes, out.level, out.data = out.changes || c.changes, max(out.level, by.level), cmp.Or(out.data, by.data)
			if out.level == admin {
				return
			}
			if target == "group" && s.kind != "user" {
				continue // it adds others, and can't act as them
			}
			if alone := s.alone(); alone.level < admin {
				with := a.levelOf(a.spread(to.list, s.all, true, true))
				if with.level > alone.level {
					out.level = max(out.level, with.level)
				}
				if alone.data == "" {
					out.data = cmp.Or(out.data, with.data)
				}
			}
		}
	})
	if !done {
		out.level = max(out.level, unknown)
	}
	return out
}

// levelOf is the most that one of a cast has.
func (a *account) levelOf(c cast) (out outcome) {
	if a.now.strict {
		for _, arn := range slices.Sorted(maps.Keys(c.as)) {
			out.data = cmp.Or(out.data, a.data(c.as[arn]))
		}
	}
	switch {
	case c.admin:
		out.level = admin
	case c.unsure:
		out.level = unknown
	default:
		for _, all := range c.as {
			if slices.ContainsFunc(all, func(q principal) bool { return a.reads(q) }) {
				out.level = sensitive
			}
		}
	}
	return out
}

// reads reports whether q may do one of sensitiveActions on anything.
func (a *account) reads(q principal) bool {
	a.now.spend(weigh(q))
	return slices.ContainsFunc(sensitiveActions().all, func(action string) bool {
		return names(q, action) && anywhere(q, []string{action}, a.now) != nil
	})
}

// leavesAccount reports whether q may assume a role of another account: what that
// one has isn't in the snapshot.
func (a *account) leavesAccount(q principal) bool {
	const action = "sts:AssumeRole"
	return slices.ContainsFunc(q.policies, func(pol policy) bool {
		return slices.ContainsFunc(pol.Doc.Statement, func(s statement) bool {
			_, ok := s.Allows(action)
			return ok && s.Effect == effectAllow && (len(s.NotResource) > 0 || slices.ContainsFunc(s.Resource, func(pat string) bool {
				arn := strings.SplitN(pat, ":", 6)
				return len(arn) < 6 || arn[4] != a.id
			}))
		})
	}) && anywhere(q, []string{action}, a.now) != nil
}

// together finds what takes more than one path. If the principal can come to have
// full access, but no path leads there with its own permissions, each path to
// someone who can change others is a part of it.
func (a *account) together(own []ownState, reaches map[string]outcome) {
	for _, to := range reaches {
		if to.level == admin {
			return
		}
	}
	full := false
	a.within(func() {
		full = len(reaches) > 0 && slices.ContainsFunc(own, func(s ownState) bool { return a.spread([]end{{is: s.all, own: true}}, nil, true, true).admin })
	})
	for field, to := range reaches {
		if full && to.changes {
			reaches[field] = outcome{level: admin, changes: true}
		}
	}
}

// surely returns the account for a search in which only what is sure counts: a
// Condition or variable that can't be decided allows nothing. It has the same meter.
func (a *account) surely() *sureAccount {
	b := *a
	b.now.strict = true
	b.assumes, b.blocked, b.taken = map[string][]string{}, map[string][]roleRow{}, map[string]took{}
	return &sureAccount{account: &b, own: map[string][]ownState{}, reads: map[string]string{}}
}

type sureAccount struct {
	*account
	own   map[string][]ownState // of the last principal
	reads map[string]string     // data of users and roles as captured
}

// maxSure limits how many targets atOnce tries.
const maxSure = 20

// atOnce is storedData for the targets as captured, without a search: it doesn't
// count steps, so it still works above the bound.
func (a *sureAccount) atOnce(p principal, target string, path Path, targets []string) string {
	if !path.Compare || target == "group" {
		return "" // the target gets something first
	}
	quick := *a.account
	quick.now.meter = nil
	var some []string
	for _, t := range targets {
		if _, known := a.reads[t]; !known {
			a.reads[t] = quick.data([]principal{a.principals[t]})
		}
		if a.reads[t] != "" && len(some) < maxSure {
			some = append(some, t)
		}
	}
	if len(some) == 0 {
		return ""
	}
	var sure []Grant
	if target == "trusting_role" {
		quick.roleTrust = slices.DeleteFunc(slices.Clone(a.roleTrust), func(r roleRow) bool { return !slices.Contains(some, r.arn) })
		sure = assumeRole(p, &quick)
	} else {
		sure = evaluate(p, path.Actions, some, nil, "", path.SameTarget, quick.now)
	}
	if ts := targetSet(sure); len(ts) > 0 {
		return a.reads[ts[0]]
	}
	return ""
}

// storedData says who may surely read or open stored data through a path of p, and
// by which action; "" if nobody, or if the search doesn't tell. targets are those
// that the path has.
func (a *sureAccount) storedData(p principal, target string, path Path, targets []string) string {
	if data := a.atOnce(p, target, path, targets); data != "" {
		return data
	}
	own, known := a.own[p.arn]
	if !known {
		if !a.within(func() { own = a.ownStates(p, true) }) {
			own = a.ownStates(p, false)
		}
		clear(a.own)
		a.own[p.arn] = own
	}
	_, _, to := a.open(p, own, true, target, path)
	return to.data
}

// data says by which action one of these, all states of one principal, may read or
// open stored data on a resource that the action has and that nothing blocks.
func (a *account) data(all []principal) string {
	list := sensitiveActions()
	for _, action := range list.data {
		for _, q := range all {
			if !names(q, action) {
				continue
			}
			var on []string
			for _, format := range list.On[action] {
				if format == "*" { // the action has no resources, so only "*" allows it
					on = append(on, probe(format))
					continue
				}
				format = partition(q.arn) + strings.ReplaceAll(format, "{account}", a.id)
				on = append(on, probe(format))
				for _, s := range about(q, []string{action}) {
					for _, pat := range s.Resource {
						for _, in := range []string{pat, strings.ReplaceAll(pat, "*", "*/*")} { // arn:aws:s3:::b* has objects too
							if r := probe(in); glob(format, r) {
								on = append(on, r)
							}
						}
					}
				}
			}
			if evaluate(q, []string{action}, on, nil, "", false, a.now) != nil {
				return q.arn + " may " + action
			}
		}
	}
	return ""
}

// probe is a resource that pattern matches, and otherwise only what covers all of it.
func probe(pattern string) string {
	return strings.NewReplacer("*", "\x00any", "?", "\x00").Replace(pattern)
}

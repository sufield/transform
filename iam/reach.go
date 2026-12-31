package iam

import (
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

// sensitiveActions are the actions of sensitive.json, sorted.
var sensitiveActions = sync.OnceValue(func() []string {
	var list struct{ Actions map[string]string }
	if err := json.Unmarshal(sensitiveJSON, &list); err != nil {
		panic(err) // it is embedded, and a test reads it
	}
	return slices.Sorted(maps.Keys(list.Actions))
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
				out = outcome{admin, true}
				return
			}
			if to.unknown {
				out.level = max(out.level, unknown)
			}
			if len(to.list) == 0 {
				continue
			}
			c := a.spread(to.list, nil, true, true)
			out.changes = out.changes || c.changes
			out.level = max(out.level, a.levelOf(c))
			if out.level == admin {
				return
			}
			if target == "group" && s.kind != "user" {
				continue // it adds others, and can't act as them
			}
			if alone := s.alone(); alone < admin {
				if with := a.levelOf(a.spread(to.list, s.all, true, true)); with > alone {
					out.level = max(out.level, with)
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
func (a *account) levelOf(c cast) level {
	switch {
	case c.admin:
		return admin
	case c.unsure:
		return unknown
	}
	for _, all := range c.as {
		if slices.ContainsFunc(all, func(q principal) bool { return a.reads(q) }) {
			return sensitive
		}
	}
	return limited
}

// reads reports whether q may do one of sensitiveActions on anything.
func (a *account) reads(q principal) bool {
	a.now.spend(weigh(q))
	return slices.ContainsFunc(sensitiveActions(), func(action string) bool {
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
			reaches[field] = outcome{admin, true}
		}
	}
}

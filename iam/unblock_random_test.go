package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A small random account, and a brute force that shares no code with the
// package: it tries every state that the moves of a principal can bring itself and
// the others to, and every action on every resource there.

// clause is one statement: an action, or * or iam:*, on one ARN or *.
type clause struct {
	deny     bool
	act, res string
}

func (c clause) hits(act, res string) bool {
	start, isPrefix := strings.CutSuffix(c.res, "*")
	return (c.act == act || c.act == "*" || c.act == "iam:*" && strings.HasPrefix(act, "iam:")) && (c.res == res || isPrefix && strings.HasPrefix(res, start))
}

type holder struct {
	arn, kind string // User, Role or Group
	inline    [][]clause
	attached  []int // policies
	groups    []int // of a user
	boundary  int   // a policy, -1 for none
	trusted   string
}

type world struct {
	budget   *int         // how many views it may still take: see errTooBig
	policies [][][]clause // versions, the first is the default
	groups   []holder
	holders  []holder
}

const (
	thirdRole = acct + "role/aws-service-role/x.amazonaws.com/r2" // protected
	function  = "lambda.amazonaws.com"
)

var (
	users = []string{acct + "user/u", acct + "user/bob"}
	roles = []string{acct + "role/r0", acct + "role/r1", thirdRole}
	teams = []string{acct + "group/g0", acct + "group/g1"}
	// What someone can create: one name for each way that a clause can tell names
	// apart. kind/z stands for all that no clause has.
	fresh = map[string][]string{"User": namesOf("user/"), "Role": namesOf("role/"), "Group": namesOf("group/")}
	// fields has the action of each path that is checked. Each of them can be
	// what a principal may do, and so can the others.
	fields = map[string]string{"create_access_key": "iam:CreateAccessKey", "add_user_to_group": "iam:AddUserToGroup",
		"update_trust_policy": "iam:UpdateAssumeRolePolicy", "attach_role_policy": "iam:AttachRolePolicy", "put_role_policy": "iam:PutRolePolicy", "assume_role": "sts:AssumeRole",
		"create_login_profile": "iam:CreateLoginProfile", "update_login_profile": "iam:UpdateLoginProfile"}
	// These need more than one action.
	longer = map[string][]string{"passrole_createfunction": {"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"},
		"attach_user_policy_access_key": {"iam:AttachUserPolicy", "iam:CreateAccessKey"}, "put_user_policy_access_key": {"iam:PutUserPolicy", "iam:CreateAccessKey"}}
	removals = strings.Fields(`iam:DetachUserPolicy iam:DeleteUserPolicy iam:DeleteUserPermissionsBoundary iam:PutUserPermissionsBoundary
		iam:DetachRolePolicy iam:DeleteRolePolicy iam:DeleteRolePermissionsBoundary iam:PutRolePermissionsBoundary
		iam:DetachGroupPolicy iam:DeleteGroupPolicy iam:RemoveUserFromGroup iam:SetDefaultPolicyVersion iam:CreatePolicyVersion
		iam:PutUserPolicy iam:PutGroupPolicy iam:AttachUserPolicy iam:AttachGroupPolicy`)
	plain    = strings.Fields(`s3:GetObject s3:PutObject sts:AssumeRole`)
	creates  = strings.Fields(`iam:CreateUser iam:CreateRole iam:CreateGroup iam:DeleteRole`)
	services = strings.Fields(`iam:PassRole lambda:CreateFunction lambda:InvokeFunction lambda:UpdateFunctionCode`)
)

func namesOf(kind string) []string {
	return []string{acct + kind + "n1", acct + kind + "n", acct + kind + "team/z", acct + kind + "z"}
}

// alike returns the one of namesOf that the same clauses hit.
func alike(arn string) string {
	if slices.Contains(roles, arn) {
		return arn
	}
	kind, name, _ := strings.Cut(strings.TrimPrefix(arn, acct), "/")
	switch {
	case name == "n1":
	case strings.HasPrefix(name, "n"):
		name = "n"
	case strings.HasPrefix(name, "team/"):
		name = "team/z"
	default:
		name = "z"
	}
	return acct + kind + "/" + name
}

func policyARN(i int) string { return fmt.Sprintf("%spolicy/m%d", acct, i) }

// everyAction and everyResource have one that no clause names, for what only a *
// covers.
func everyAction() []string {
	out := slices.Concat(removals, plain, services, creates, []string{"iam:Other", "x:Other"})
	for _, a := range fields {
		out = append(out, a)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func everyResource() []string {
	return slices.Concat(existing(), fresh["User"], fresh["Role"], fresh["Group"])
}

func existing() []string {
	return slices.Concat(users, roles, teams, []string{policyARN(0), policyARN(1), policyARN(2), policyARN(3), "arn:other"})
}

func randomWorld(r *rand.Rand) world {
	one := func(list []string) string { return list[r.IntN(len(list))] }
	var paths, prefixes []string
	for _, kind := range []string{"user/", "role/", "group/"} {
		prefixes = append(prefixes, acct+kind+"n1", acct+kind+"n*", acct+kind+"team/*", acct+kind+"*")
	}
	for _, f := range []string{"create_access_key", "create_login_profile", "add_user_to_group", "update_trust_policy", "attach_role_policy", "put_role_policy"} {
		paths = append(paths, fields[f])
	}
	powers := func(n int) (out []clause) {
		for range r.IntN(n + 1) {
			c := clause{act: one(slices.Concat(removals, removals, paths, paths, creates, creates, services, services)), res: "*"}
			if r.Float64() < .3 && strings.HasPrefix(c.act, "iam:") {
				c.res = one(slices.Concat(existing(), prefixes))
			}
			out = append(out, c)
		}
		if n > 1 && r.Float64() < .15 { // one role, made anew
			on := one(roles)
			for _, act := range []string{"iam:DeleteRole", "iam:CreateRole", one([]string{"iam:PutRolePolicy", "iam:AttachRolePolicy"}), "iam:DetachRolePolicy", "iam:DeleteRolePolicy"} {
				if r.Float64() < .85 {
					out = append(out, clause{act: act, res: on})
				}
			}
		}
		if n > 1 && r.Float64() < .3 { // all of one path
			for _, act := range longer["passrole_createfunction"] {
				out = append(out, clause{act: act, res: "*"})
			}
			if r.Float64() < .3 {
				out[len(out)-3].res = one(prefixes)
			}
		}
		return out
	}
	mixed := func() (out []clause) {
		for _, a := range plain {
			if r.Float64() < .3 {
				out = append(out, clause{act: a, res: "*"})
			}
			if r.Float64() < .25 {
				out = append(out, clause{deny: true, act: a, res: "*"})
			}
		}
		if r.Float64() < .3 {
			out = append(out, powers(1)...)
		}
		if r.Float64() < .3 {
			out = append(out, clause{deny: true, act: one(slices.Concat(paths, creates, removals)), res: one([]string{"*", "*", one(prefixes)})})
		}
		if r.Float64() < .2 {
			out = append(out, clause{act: "iam:*", res: "*"})
		}
		return out
	}
	budget := 40_000
	w := world{budget: &budget}
	for range 4 { // the last one can only be a boundary
		versions := [][]clause{mixed()}
		for r.Float64() < .2 && len(versions) < 3 {
			versions = append(versions, mixed())
		}
		w.policies = append(w.policies, versions)
	}
	w.policies[3][0] = append(w.policies[3][0], clause{act: "iam:*", res: "*"})
	hold := func(arn, kind string) holder {
		h := holder{arn: arn, kind: kind, boundary: -1}
		for i := range 3 {
			if r.Float64() < .3 {
				h.attached = append(h.attached, i)
			}
		}
		if r.Float64() < .4 {
			h.inline = append(h.inline, mixed())
		}
		if kind != "Group" && r.Float64() < .25 {
			h.boundary = r.IntN(4)
		}
		return h
	}
	for _, g := range teams {
		w.groups = append(w.groups, hold(g, "Group"))
	}
	for _, arn := range fresh["Group"] { // nobody has made them yet
		w.groups = append(w.groups, holder{arn: arn, kind: "Group", boundary: -1})
	}
	for i, arn := range slices.Concat(users, roles) {
		h := hold(arn, "User")
		if i >= len(users) {
			h.kind = "Role"
			h.trusted = one(slices.Concat(users, roles, []string{acct + "root", acct + "root", acct + "user/gone", acct + "user/gone", function, function}))
		} else if r.Float64() < .4 {
			h.groups = []int{r.IntN(2)}
		}
		if i == 0 || r.Float64() < .3 {
			h.inline = append(h.inline, powers(5))
		}
		if i == 0 && r.Float64() < .2 { // u fills groups, and may have a Deny that makes them useless for itself
			h.attached, h.boundary = nil, -1
			h.inline = [][]clause{{{act: "iam:AddUserToGroup", res: "*"}, {act: one([]string{"iam:CreateAccessKey", "iam:CreateLoginProfile"}), res: "*"}}}
			for _, act := range slices.Concat(plain, []string{"iam:CreateUser", "iam:PutGroupPolicy"}) {
				if r.Float64() < .5 {
					h.inline[0] = append(h.inline[0], clause{deny: strings.Contains(act, ":Get") || strings.HasPrefix(act, "sts:"), act: act, res: "*"})
				}
			}
		}
		if i == 0 && r.Float64() < .3 { // a group has a policy of u
			w.groups[0].attached = slices.Clone(h.attached)
		}
		w.holders = append(w.holders, h)
	}
	return w
}

// version of a policy: how a part is.
const (
	whole = 0  // above it: another version
	away  = -1 //
	bare  = -2 // written anew, without a Deny
)

// part is a policy, or the boundary, that a holder has.
type part struct {
	policy   int // -1: inline
	text     []clause
	owner    holder
	group    int // -1: the holder's own
	boundary bool
}

// errTooBig ends a world with too many states to try them all in time. The test
// counts those.
var errTooBig = errors.New("too many states")

// view is what a holder has in one state.
type view struct {
	holder
	rights []clause
	bound  []clause
	free   bool // without a boundary
	named  []clause
	past   []*view // the states before it, and itself
	joined []int   // the groups that others put it in
	more   []clause
	how    []int // what became of each part
	key    string
	masks  []uint32 // by action: the resources that it may do it on
}

var actionAt, resourceAt = places(everyAction()), places(everyResource())

func places(list []string) map[string]int {
	out := map[string]int{}
	for i, x := range list {
		out[x] = i
	}
	return out
}

// reached has the resources that each clause pattern hits, as bits.
var reached = sync.OnceValue(func() map[string]uint32 {
	out := map[string]uint32{}
	pats := append(everyResource(), "*")
	for _, kind := range []string{"user/", "role/", "group/"} {
		pats = append(pats, acct+kind+"n*", acct+kind+"team/*", acct+kind+"*")
	}
	for _, pat := range pats {
		for res, j := range resourceAt {
			if (clause{act: "*", res: pat}).hits("", res) {
				out[pat] |= 1 << j
			}
		}
	}
	return out
})

// sides returns, by action, what the clauses allow and what they deny.
func sides(list []clause) (yes, no []uint32) {
	yes, no = make([]uint32, len(actionAt)), make([]uint32, len(actionAt))
	for _, c := range list {
		side, on := yes, reached()[c.res]
		if c.deny {
			side = no
		}
		if i, one := actionAt[c.act]; one {
			side[i] |= on
			continue
		}
		for act, i := range actionAt {
			if (clause{act: c.act, res: "*"}).hits(act, "") {
				side[i] |= on
			}
		}
	}
	return yes, no
}

func (v *view) all() []uint32 {
	if v.masks == nil {
		yes, no := sides(v.rights)
		most, never := sides(v.bound)
		v.masks = yes
		for i := range yes {
			v.masks[i] &^= no[i] | never[i]
			if !v.free {
				v.masks[i] &= most[i]
			}
		}
	}
	return v.masks
}

func (v *view) may(act, res string) bool { return v.all()[actionAt[act]]&(1<<resourceAt[res]) != 0 }

func denies(list []clause, act, res string) bool {
	return slices.ContainsFunc(list, func(c clause) bool { return c.deny && c.hits(act, res) })
}

func allowed(list []clause, act, res string) bool {
	return !denies(list, act, res) && slices.ContainsFunc(list, func(c clause) bool { return !c.deny && c.hits(act, res) })
}

func fixed(arn string) bool { return arn == thirdRole }

func hasADeny(list []clause) bool {
	return slices.ContainsFunc(list, func(c clause) bool { return c.deny })
}

func (w world) parts(h holder, joined []int, more []clause) []part {
	var out []part
	add := func(o holder, group int) {
		for _, p := range o.attached {
			out = append(out, part{policy: p, owner: o, group: group})
		}
		for _, t := range o.inline {
			out = append(out, part{policy: -1, text: t, owner: o, group: group})
		}
	}
	add(h, -1)
	for _, g := range slices.Concat(h.groups, joined) {
		add(w.groups[g], g)
	}
	if more != nil {
		out = append(out, part{policy: -1, text: more, group: -1})
	}
	if h.boundary >= 0 {
		out = append(out, part{policy: h.boundary, owner: h, group: -1, boundary: true})
	}
	return out
}

// views lists every state that moves can bring h to. can says who may move, given
// h as it is. With own, h itself moves, and only to take off a block. from is how
// h is before it joins a group, nil for as captured. With keep these parts stay,
// but for the version of a policy that the group has too.
func (w world) views(h holder, joined []int, more []clause, own bool, from []int, keep bool, can func(now *view, act, res string) bool) []*view {
	parts := w.parts(h, joined, more)
	text := func(i, how int) []clause {
		p := parts[i]
		all := [][]clause{p.text}
		if p.policy >= 0 {
			all = w.policies[p.policy]
		}
		if how > 0 {
			return all[how]
		}
		if how == bare {
			return slices.DeleteFunc(slices.Clone(all[0]), func(c clause) bool { return c.deny })
		}
		return all[0]
	}
	still, start := 0, make([]int, len(parts))
	if from != nil {
		if h.boundary >= 0 {
			start[len(parts)-1] = from[len(from)-1]
			from = from[:len(from)-1]
		}
		had := copy(start, from)
		if keep {
			still = had
		}
		for i := had; i < len(parts) && !parts[i].boundary; i++ {
			for j := range had {
				if parts[i].policy >= 0 && parts[j].policy == parts[i].policy && start[j] != away {
					start[i] = start[j]
				}
			}
		}
	}
	look := func(how []int) *view {
		v := &view{holder: h, free: true, how: how, key: fmt.Sprint(how), joined: joined, more: more}
		for i, p := range parts {
			switch {
			case how[i] == away:
			case p.boundary:
				v.free, v.bound = false, text(i, how[i])
			default:
				v.rights = append(v.rights, text(i, how[i])...)
				for _, c := range text(i, whole) {
					if !c.deny {
						v.named = append(v.named, c)
					}
				}
			}
		}
		return v
	}
	out, hows := []*view{look(start)}, [][]int{start}
	out[0].past = out[:1:1]
	place := map[string]int{out[0].key: 0}
	depth := []int{0}
	for i := 0; i < len(out); i++ {
		move := func(act, res string, change func(how []int)) {
			how := slices.Clone(hows[i])
			change(how)
			key := fmt.Sprint(how)
			j, known := place[key]
			if key == out[i].key || !can(out[i], act, res) {
				return
			}
			if !known {
				if *w.budget--; *w.budget < 0 {
					panic(errTooBig)
				}
				j = len(out)
				place[key] = j
				v := look(how)
				v.past = []*view{v}
				out, hows, depth = append(out, v), append(hows, how), append(depth, depth[i]+1)
			}
			if own && depth[j] > depth[i] {
				for _, v := range out[i].past {
					if !slices.Contains(out[j].past, v) {
						out[j].past = append(out[j].past, v)
					}
				}
			}
		}
		for n, p := range parts {
			if n < still || keep && p.boundary || hows[i][n] == away || p.owner.arn == "" {
				continue
			}
			set := func(to int) func([]int) { return func(how []int) { how[n] = to } }
			if p.boundary {
				if !fixed(h.arn) {
					move("iam:Delete"+h.kind+"PermissionsBoundary", h.arn, set(away))
					move("iam:Put"+h.kind+"PermissionsBoundary", h.arn, set(away))
				}
			} else if hasADeny(text(n, hows[i][n])) && !fixed(p.owner.arn) {
				if p.policy < 0 {
					move("iam:Delete"+p.owner.kind+"Policy", p.owner.arn, set(away))
					move("iam:Put"+p.owner.kind+"Policy", p.owner.arn, set(bare))
				} else {
					move("iam:Detach"+p.owner.kind+"Policy", p.owner.arn, set(away))
				}
				if p.group >= 0 {
					move("iam:RemoveUserFromGroup", w.groups[p.group].arn, func(how []int) {
						for m, o := range parts {
							if o.group == p.group && m >= still {
								how[m] = away
							}
						}
					})
				}
			}
			if p.policy < 0 || own && !p.boundary && !hasADeny(text(n, whole)) {
				continue
			}
			all := func(to int) func([]int) {
				return func(how []int) {
					for m, o := range parts {
						if o.policy != p.policy || how[m] == away {
							continue
						}
						how[m] = to
						if o.boundary && to == bare {
							how[m] = away
						}
					}
				}
			}
			if p.boundary || hasADeny(text(n, hows[i][n])) {
				move("iam:CreatePolicyVersion", policyARN(p.policy), all(bare))
			}
			for v := range w.policies[p.policy] {
				move("iam:SetDefaultPolicyVersion", policyARN(p.policy), all(v))
			}
		}
	}
	return out
}

func union32(views []*view) []uint32 {
	masks := make([]uint32, len(actionAt))
	for _, v := range views {
		for i, m := range v.all() {
			masks[i] |= m
		}
	}
	return masks
}

// together says what at least one of these may do.
func together(views []*view) func(act, res string) bool {
	masks := union32(views)
	return func(act, res string) bool { return masks[actionAt[act]]&(1<<resourceAt[res]) != 0 }
}

// raised reports whether someone can add any permission to h itself.
func (w world) raised(h holder, joined []int, can func(act, res string) bool) bool {
	ok := !fixed(h.arn) && (can("iam:Put"+h.kind+"Policy", h.arn) || can("iam:Attach"+h.kind+"Policy", h.arn))
	for _, p := range h.attached {
		ok = ok || can("iam:CreatePolicyVersion", policyARN(p))
	}
	for _, g := range slices.Concat(h.groups, joined) {
		ok = ok || w.raised(w.groups[g], nil, can)
	}
	return ok
}

// assumes reports whether v can assume r.
func (v *view) assumes(r holder) bool {
	const sts = "sts:AssumeRole"
	if v.arn == r.arn || v.kind == "Group" || denies(v.rights, sts, r.arn) || denies(v.bound, sts, r.arn) {
		return false
	}
	bounded := v.free || allowed(v.bound, sts, r.arn)
	return r.trusted == v.arn && (v.kind == "User" || bounded) || r.trusted == acct+"root" && v.may(sts, r.arn)
}

// exceeds reports whether v may do something that old may not.
func (v *view) exceeds(old *view) bool {
	for i, may := range v.all() {
		if may&^old.all()[i] != 0 {
			return true
		}
	}
	return false
}

// stronger lists the targets that can come to give now more than its first state
// has.
func (w world) stronger(first, now *view, makes func(act, res string) bool) map[string]bool {
	can := together(now.past)
	move := func(_ *view, act, res string) bool { return can(act, res) }
	out, edges := map[string]bool{}, map[string][]string{}
	for _, h := range w.holders {
		if h.arn == first.arn {
			continue
		}
		out[h.arn] = w.raised(h, nil, can) || h.kind == "User" && w.inTeam(h, first, now, makes)
		for _, v := range w.views(h, nil, nil, false, nil, false, move) {
			out[h.arn] = out[h.arn] || v.exceeds(first)
			for _, r := range w.holders {
				if r.kind == "Role" && r.arn != first.arn && v.assumes(r) {
					edges[h.arn] = append(edges[h.arn], r.arn)
				}
			}
		}
	}
	for range w.holders {
		for from, to := range edges {
			out[from] = out[from] || slices.ContainsFunc(to, func(r string) bool { return out[r] })
		}
	}
	for _, g := range w.groups[:len(teams)] {
		out[g.arn] = w.raised(g, nil, can)
		who, joined, from := g, []int(nil), []int(nil)
		if first.kind == "User" { // it joins with all that it has then
			who, joined, from = first.holder, []int{slices.Index(teams, g.arn)}, now.how
		}
		for _, v := range w.views(who, joined, nil, false, from, from != nil, move) {
			alone := now
			if from != nil { // the same without the group, but in the version that a policy has by then
				how := slices.Clone(v.how[:len(from)])
				if who.boundary >= 0 {
					how[len(how)-1] = v.how[len(v.how)-1]
				}
				alone = w.views(who, nil, nil, false, how, false, func(*view, string, string) bool { return false })[0]
			}
			out[g.arn] = out[g.arn] || v.exceeds(first) && v.exceeds(alone)
		}
	}
	return out
}

// creatable lists what the ones who can do what can says could make of a kind.
func creatable(kind string, can func(act, res string) bool) []holder {
	var out []holder
	for _, arn := range fresh[kind] {
		if can("iam:Create"+kind, arn) {
			out = append(out, holder{arn: arn, kind: kind, boundary: -1})
		}
	}
	return out
}

// newTeam returns the place of a new group that a user can be put in and that can
// get a policy, or -1. All of them give the same.
func (w world) newTeam(makes, can func(act, res string) bool) int {
	for _, g := range creatable("Group", makes) {
		if can("iam:AddUserToGroup", g.arn) && w.raised(g, nil, can) {
			return slices.IndexFunc(w.groups, func(o holder) bool { return o.arn == g.arn })
		}
	}
	return -1
}

// actors lists who now can come to act as, and what each can be then. Without
// raising nobody gets a policy on the way.
func (w world) actors(now *view, raising bool) map[string][]*view {
	as, _ := w.spread(map[string][]*view{now.arn: now.past}, now, nil, raising, false)
	return as
}

// spread lists who can come to act as whom from these views, which are of now if
// there is one. help may change others too, but doesn't act as anyone. With sure it
// leaves out a function whose role isn't known. everything says that they may do
// everything together.
func (w world) spread(start map[string][]*view, now *view, help []*view, raising, sure bool) (as map[string][]*view, everything bool) {
	as = map[string][]*view{}
	maps.Copy(as, start)
	itself := func(string, string) bool { return false }
	if now != nil {
		itself = together(now.past)
	}
	begun := false
	extra := map[string]bool{}  // what others gave: a group or everything
	with := map[string]string{} // what all may do together, when a holder's views were made: the same gives the same
	for size, given := 0, 0; ; {
		var all []*view
		for _, views := range as {
			all = append(all, views...)
		}
		if len(all) == size && len(extra) == given && begun {
			return as, false
		}
		size, given, begun = len(all), len(extra), true
		full := len(all) > 0 && !slices.ContainsFunc(union32(all), func(m uint32) bool { return m != 1<<len(resourceAt)-1 })
		steppers := all
		all = slices.Concat(all, help)
		can, masks := together(all), union32(all)
		powers := fmt.Sprint(masks)
		if full { // it may do everything: nobody adds to that
			for _, h := range w.holders {
				if as[h.arn] == nil && !fixed(h.arn) {
					as[h.arn] = w.views(h, nil, nil, false, nil, false, func(*view, string, string) bool { return false })
				}
			}
			return as, true
		}
		// Of the new ones, the first that someone can use, and the first that can get
		// a policy too: the others give the same.
		var makes []holder
		for _, h := range slices.Concat(creatable("User", can), creatable("Role", can)) {
			usable := h.kind == "Role" || can("iam:CreateAccessKey", h.arn) || can("iam:CreateLoginProfile", h.arn)
			same := func(o holder) bool {
				return o.kind == h.kind && (!raising || w.raised(o, nil, can) || !w.raised(h, nil, can))
			}
			if usable && !slices.ContainsFunc(makes, same) {
				makes = append(makes, h)
			}
		}
		for arn, views := range start { // who isn't one of the holders, but in a group
			if !slices.ContainsFunc(w.holders, func(o holder) bool { return o.arn == arn }) {
				makes = append(makes, views[0].holder)
			}
		}
		for _, h := range slices.Concat(w.holders, makes) {
			isNew := !slices.ContainsFunc(w.holders, func(o holder) bool { return o.arn == h.arn })
			if isNew && as[h.arn] == nil {
				as[h.arn] = w.views(h, nil, nil, false, nil, false, func(*view, string, string) bool { return false })
			}
			for _, v := range steppers {
				ok := v.may("iam:CreateAccessKey", h.arn) || v.may("iam:CreateLoginProfile", h.arn) || v.may("iam:UpdateLoginProfile", h.arn)
				if h.kind == "Role" {
					ok = v.assumes(h) || v.may("iam:UpdateAssumeRolePolicy", h.arn) && !fixed(h.arn)
					if h.trusted == function {
						ok = ok || !sure && v.may("lambda:UpdateFunctionCode", "arn:other") ||
							v.may("iam:PassRole", h.arn) && v.may("lambda:CreateFunction", "arn:other") && v.may("lambda:InvokeFunction", "arn:other")
					}
				}
				if ok && as[h.arn] == nil {
					as[h.arn] = w.views(h, nil, nil, false, nil, false, func(*view, string, string) bool { return false })
				}
			}
			if h.kind == "Role" && !isNew && raising && (can("iam:PutRolePolicy", h.arn) || can("iam:AttachRolePolicy", h.arn)) && can("iam:CreateRole", h.arn) && w.free(h.arn, all) {
				more := []clause{{act: "*", res: "*"}} // made anew, with this
				as[h.arn] = []*view{w.views(holder{arn: h.arn, kind: "Role", boundary: -1}, nil, more, false, nil, false, func(*view, string, string) bool { return false })[0]}
				continue
			}
			if as[h.arn] == nil || with[h.arn] == powers {
				continue
			}
			with[h.arn] = powers
			places := []int{}
			for g, team := range teams {
				if can("iam:AddUserToGroup", team) {
					places = append(places, g)
				}
			}
			if g := w.newTeam(can, can); raising && g >= 0 {
				places = append(places, g)
			}
			joins := [][]int{nil}
			for _, g := range places {
				if h.kind == "User" && !slices.Contains(h.groups, g) {
					for _, j := range joins {
						joins = append(joins, append(slices.Clone(j), g))
					}
				}
			}
			seen := map[string]bool{}
			var views []*view
			var from []int
			if now != nil && h.arn == now.arn {
				from = now.how
			} else if start[h.arn] != nil {
				as[h.arn] = w.grow(start[h.arn], joins, raising, can, func(list any) { extra[fmt.Sprint(h.arn, list)] = true })
				continue
			}
			for _, joined := range joins {
				var more []clause
				if raising && w.raised(h, joined, can) {
					more = []clause{{act: "*", res: "*"}}
				}
				extra[fmt.Sprint(h.arn, joined, more)] = true
				for _, v := range w.views(h, joined, more, false, from, false, func(_ *view, act, res string) bool {
					return can(act, res) && (now == nil || h.arn != now.arn || !itself(act, res))
				}) {
					if key := fmt.Sprint(joined, more, v.key); !seen[key] {
						seen[key] = true
						views = append(views, v)
					}
				}
			}
			if now != nil && h.arn == now.arn {
				views = append(slices.Clone(now.past), views...)
			}
			as[h.arn] = views
		}
	}
}

// grow is what others can make of someone that a path leads to.
func (w world) grow(start []*view, joins [][]int, raising bool, can func(act, res string) bool, tell func(any)) (out []*view) {
	seen := map[string]bool{}
	for _, v := range start {
		out = append(out, v)
		for _, add := range joins {
			joined, more := slices.Clone(v.joined), v.more
			for _, g := range add {
				if !slices.Contains(joined, g) {
					joined = append(joined, g)
				}
			}
			if more != nil && len(joined) > len(v.joined) {
				continue // it has everything
			}
			if raising && w.raised(v.holder, joined, can) {
				more = everyone
			}
			tell(fmt.Sprint(joined, more))
			for _, o := range w.views(v.holder, joined, more, false, v.how, false, func(_ *view, act, res string) bool { return can(act, res) }) {
				if key := fmt.Sprint(joined, more, o.key); !seen[key] {
					seen[key] = true
					out = append(out, o)
				}
			}
		}
	}
	return out
}

var everyone = []clause{{act: "*", res: "*"}} // what an admin has

// giving are the paths that add a policy to their target.
var giving = strings.Fields("attach_role_policy put_role_policy attach_user_policy_access_key put_user_policy_access_key")

// after is what now can make of the target of a path once the path has given it.
func (w world) after(now *view, makes func() func(act, res string) bool, field string, t holder) []*view {
	can := together(now.past)
	move := func(_ *view, act, res string) bool { return can(act, res) }
	never := func(*view, string, string) bool { return false }
	if slices.Contains(giving, field) {
		if t.arn == now.arn {
			return w.views(t, nil, everyone, false, now.how, false, never)
		}
		return w.views(t, nil, everyone, false, nil, false, move)
	}
	joins := [][]int{nil}
	if t.kind == "User" {
		var places []int
		for g, team := range teams {
			if can("iam:AddUserToGroup", team) && !slices.Contains(t.groups, g) {
				places = append(places, g)
			}
		}
		if g := w.newTeam(makes(), can); g >= 0 {
			places = append(places, g)
		}
		for _, g := range places {
			for _, j := range joins {
				joins = append(joins, append(slices.Clone(j), g))
			}
		}
	}
	return w.grow(w.views(t, nil, nil, false, nil, false, never), joins, true, can, func(any) {})
}

// admins says which paths of h, in the state now, lead to full access: first by what
// the target can do, then also with the help of what h may do itself. any says that
// all paths together do. For a group it leaves out the blocks of h, so
// that one can be too high.
func (w world) admins(now *view, targets map[string][]string) (out map[string]bool, any bool) {
	out = map[string]bool{}
	alone := sync.OnceValue(func() bool {
		if _, full := w.spread(nil, nil, now.past, true, true); full {
			return true
		}
		return slices.ContainsFunc(now.past, func(v *view) bool {
			return !slices.ContainsFunc(v.all(), func(m uint32) bool { return m != 1<<len(resourceAt)-1 })
		})
	})
	makes := sync.OnceValue(func() func(act, res string) bool { return w.makes(now) })
	readers := func(as map[string][]*view) (out []string) {
		for arn, views := range as {
			if slices.ContainsFunc(views, func(v *view) bool { return v.may("s3:GetObject", "arn:other") }) {
				out = append(out, arn)
			}
		}
		return out
	}
	read := func(field string, sure, others []string) { // who reads, and who does with the help of h
		targets["reads "+field] = append(targets["reads "+field], sure...)
		targets["may read "+field] = slices.Concat(targets["may read "+field], sure, others)
	}
	who := map[string][2][]string{}
	same := map[string]bool{} // paths to the same targets that do the same
	for _, field := range slices.Concat(slices.Collect(maps.Keys(fields)), slices.Collect(maps.Keys(longer))) {
		list := targets[field]
		key := fmt.Sprint(slices.Contains(giving, field), field == "add_user_to_group", field == "passrole_createfunction", slices.Sorted(slices.Values(list)), slices.Sorted(slices.Values(targets[field+" name"])))
		if yes, known := same[key]; known {
			out[field] = yes
			read(field, who[key][0], who[key][1])
			continue
		}
		start := map[string][]*view{}
		for _, arn := range list {
			i := slices.IndexFunc(w.holders, func(h holder) bool { return h.arn == arn })
			g := slices.Index(teams, arn)
			switch {
			case i >= 0:
				start[arn] = append(start[arn], w.after(now, makes, field, w.holders[i])...)
			case g >= 0: // who joins has no block, so nothing of h matters but its name
				who := holder{arn: now.arn, kind: "User", boundary: -1, groups: []int{g}}
				if now.kind != "User" {
					who.arn = acct + "user/z"
				}
				can := together(now.past)
				var more []clause
				if w.raised(w.groups[g], nil, can) {
					more = everyone
				}
				start[who.arn] = append(start[who.arn], w.views(who, nil, more, false, nil, false, func(_ *view, act, res string) bool { return can(act, res) })...)
			}
		}
		for _, name := range targets[field+" name"] {
			kind, _, _ := strings.Cut(strings.TrimPrefix(name, acct), "/")
			h := holder{arn: name, kind: strings.ToUpper(kind[:1]) + kind[1:], boundary: -1}
			if h.kind != "User" || slices.Contains(giving, field) {
				out[field] = true // it counts only because it can get a policy, and nothing blocks it
				continue
			}
			start[name] = append(start[name], w.after(now, makes, field, h)...)
		}
		if len(start) == 0 || out[field] {
			continue
		}
		as, full := w.spread(start, nil, nil, true, true)
		out[field] = full
		sure, others := readers(as), []string(nil)
		if !out[field] && !alone() && (now.kind == "User" || field != "add_user_to_group") { // a role adds others, and can't act as them
			as, out[field] = w.spread(start, nil, now.past, true, true)
			others = readers(as)
		}
		same[key], who[key] = out[field], [2][]string{sure, others}
		read(field, sure, others)
	}
	_, any = w.spread(map[string][]*view{now.arn: now.past}, now, nil, true, true)
	return out, any
}

// makes says what whoever now can act as may do together. iam:CreateRole counts on
// a role that exists only if they can delete it.
func (w world) makes(now *view) func(act, res string) bool {
	var all []*view
	for _, views := range w.actors(now, false) {
		all = append(all, views...)
	}
	can := together(all)
	return func(act, res string) bool { return can(act, res) && (act != "iam:CreateRole" || w.free(res, all)) }
}

// free reports whether nobody has the name of a role, or all can delete who has it.
func (w world) free(role string, all []*view) bool {
	i := slices.IndexFunc(w.holders, func(h holder) bool { return h.arn == role })
	if i < 0 {
		return true
	}
	h := w.holders[i]
	can := together(slices.DeleteFunc(slices.Clone(all), func(v *view) bool { return v.arn == role })) // it can't go on without itself
	return !fixed(role) && can("iam:DeleteRole", role) && (h.attached == nil || can("iam:DetachRolePolicy", role)) && (h.inline == nil || can("iam:DeleteRolePolicy", role))
}

// inTeam reports whether u may do more than first in a group that now puts it in.
func (w world) inTeam(u holder, first, now *view, makes func(act, res string) bool) bool {
	can := together(now.past)
	for g, arn := range teams {
		if !slices.Contains(u.groups, g) && can("iam:AddUserToGroup", arn) && (w.raised(w.groups[g], nil, can) || slices.ContainsFunc(w.views(u, []int{g}, nil, false, nil, false,
			func(_ *view, act, res string) bool { return can(act, res) }), func(v *view) bool { return v.exceeds(first) })) {
			return true
		}
	}
	return slices.ContainsFunc(fresh["Group"], func(arn string) bool { return can("iam:AddUserToGroup", arn) }) && w.newTeam(makes, can) >= 0
}

// aNew says for which paths something that doesn't exist yet can be a target of
// now, and its names. does says what first could do on the way, all at the same time.
func (w world) aNew(first, now *view, makes func() func(act, res string) bool, does func(res string, acts ...string) bool) map[string][]string {
	out := map[string][]string{}
	can := together(now.past)
	inTeam := sync.OnceValue(func() bool {
		return w.inTeam(holder{arn: fresh["User"][0], kind: "User", boundary: -1}, first, now, makes())
	})
	raised := func(h holder) bool { return w.raised(h, nil, can) }
	for _, c := range []struct {
		kind, field string
		more        func(h holder) bool // what gives the new one more access, if the path doesn't
	}{
		{"User", "create_access_key", func(h holder) bool { return raised(h) || inTeam() }},
		{"User", "create_login_profile", func(h holder) bool { return raised(h) || inTeam() }},
		{"User", "attach_user_policy_access_key", nil},
		{"User", "put_user_policy_access_key", nil},
		{"Role", "attach_role_policy", nil},
		{"Role", "put_role_policy", nil},
		{"Role", "passrole_createfunction", raised},
		{"Group", "add_user_to_group", raised},
	} {
		acts := longer[c.field]
		if acts == nil {
			acts = []string{fields[c.field]}
		}
		names := fresh[c.kind]
		if c.kind == "Role" {
			names = slices.Concat(names, roles)
		}
		for _, arn := range names {
			h := holder{arn: arn, kind: c.kind, boundary: -1}
			if does(arn, acts...) && (c.more == nil || c.more(h)) && makes()("iam:Create"+c.kind, arn) {
				out[c.field] = append(out[c.field], arn)
			}
		}
	}
	return out
}

// open lists the targets of each path of h. "removal" has those that are open
// only because h removes a block of its own.
func (w world) open(h holder) map[string][]string {
	out := map[string][]string{}
	add := func(field, arn string, i int) {
		out[field] = append(out[field], arn)
		if i > 0 {
			out["removal"] = append(out["removal"], field+" "+arn)
		}
	}
	states := w.views(h, nil, nil, true, nil, false, func(now *view, act, res string) bool { return now.may(act, res) })
	for i, now := range states {
		does := func(res string, acts ...string) bool { // lambda's actions are on any resource
			return slices.ContainsFunc(now.past, func(v *view) bool {
				return !slices.ContainsFunc(acts, func(act string) bool {
					on := res
					if strings.HasPrefix(act, "lambda:") {
						on = "arn:other"
					}
					return !v.may(act, on) || !slices.ContainsFunc(v.named, func(c clause) bool { return c.hits(act, on) })
				})
			})
		}
		known := func(field, arn string) bool { return slices.Contains(out[field], arn) } // in a state before
		makes := sync.OnceValue(func() func(act, res string) bool { return w.makes(now) })
		stronger := sync.OnceValue(func() map[string]bool {
			return w.stronger(states[0], now, func(act, res string) bool { return makes()(act, res) })
		})
		actors := sync.OnceValue(func() map[string][]*view { return w.actors(now, true) })
		for field, names := range w.aNew(states[0], now, makes, does) {
			out[field+" name"] = append(out[field+" name"], names...)
			if !known(field, "new") {
				add(field, "new", i)
				out["new"] = append(out["new"], field)
			}
		}
		for _, t := range slices.Concat(w.groups[:len(teams)], w.holders) {
			switch {
			case t.kind == "User":
				for _, f := range []string{"create_access_key", "create_login_profile", "update_login_profile"} {
					if t.arn != h.arn && !known(f, t.arn) && does(t.arn, fields[f]) && stronger()[t.arn] {
						add(f, t.arn, i)
					}
				}
				for _, f := range []string{"attach_user_policy_access_key", "put_user_policy_access_key"} {
					if t.arn != h.arn && !known(f, t.arn) && does(t.arn, longer[f]...) {
						add(f, t.arn, i)
					}
				}
			case t.kind == "Group":
				g := slices.Index(teams, t.arn)
				if !slices.Contains(h.groups, g) && !known("add_user_to_group", t.arn) && does(t.arn, "iam:AddUserToGroup") && stronger()[t.arn] {
					add("add_user_to_group", t.arn, i)
				}
			default:
				if t.arn != h.arn && !known("assume_role", t.arn) && slices.ContainsFunc(now.past, func(v *view) bool {
					return v.assumes(t) && (t.trusted == h.arn || slices.ContainsFunc(v.named, func(c clause) bool { return c.hits("sts:AssumeRole", t.arn) }))
				}) && stronger()[t.arn] {
					add("assume_role", t.arn, i)
				}
				const pass = "passrole_createfunction"
				if t.arn != h.arn && t.trusted == function && !known(pass, t.arn) && does(t.arn, longer[pass]...) && stronger()[t.arn] {
					add(pass, t.arn, i)
				}
				if fixed(t.arn) {
					continue
				}
				if t.arn != h.arn && !known("update_trust_policy", t.arn) && does(t.arn, "iam:UpdateAssumeRolePolicy") && stronger()[t.arn] {
					add("update_trust_policy", t.arn, i)
				}
				for _, f := range []string{"attach_role_policy", "put_role_policy"} {
					if !known(f, t.arn) && does(t.arn, fields[f]) && actors()[t.arn] != nil {
						add(f, t.arn, i)
					}
				}
			}
		}
	}
	return out
}

// follow adds to what open found which of its paths lead to an admin, and whether
// all paths together do. It is false if that takes too long.
func (w world) follow(h holder, found map[string][]string) (ok bool) {
	budget := 60_000
	w.budget = &budget
	defer func() {
		if r := recover(); r != nil && r != errTooBig {
			panic(r)
		}
	}()
	states := w.views(h, nil, nil, true, nil, false, func(now *view, act, res string) bool { return now.may(act, res) })
	for _, now := range states {
		if slices.ContainsFunc(states, func(v *view) bool { return v != now && slices.Contains(v.past, now) }) {
			continue // h goes on
		}
		full, any := w.admins(now, found)
		for field, yes := range full {
			if yes && !slices.Contains(found["admin"], field) {
				found["admin"] = append(found["admin"], field)
			}
		}
		if any {
			found["any admin"] = []string{"yes"}
		}
	}
	return true
}

// openAll is open for every holder. It is false if the world is too big.
func (w world) openAll() (out []map[string][]string, ok bool) {
	defer func() {
		if r := recover(); r != nil && r != errTooBig {
			panic(r)
		}
	}()
	for _, h := range w.holders {
		out = append(out, w.open(h))
	}
	return out, true
}

func (w world) String() string {
	var b strings.Builder
	for i, versions := range w.policies {
		fmt.Fprintf(&b, "policy %d: %v\n", i, versions)
	}
	for _, h := range slices.Concat(w.groups[:len(teams)], w.holders) {
		fmt.Fprintf(&b, "%+v\n", h)
	}
	return strings.ReplaceAll(b.String(), acct, "")
}

func text(list []clause) string {
	stmts := []map[string]string{}
	for _, c := range list {
		stmts = append(stmts, map[string]string{"Effect": map[bool]string{false: "Allow", true: "Deny"}[c.deny], "Action": c.act, "Resource": c.res})
	}
	b, _ := json.Marshal(map[string]any{"Statement": stmts})
	return string(b)
}

func (w world) store(t *testing.T, db *sql.DB) {
	for table := range Tables {
		if table != "_snapshot_meta" {
			exec(t, db, `DELETE FROM `+table)
		}
	}
	for i, versions := range w.policies {
		managed(t, db, fmt.Sprint("m", i), text(versions[0]))
		for v, c := range versions {
			addVersion(t, db, policyARN(i), fmt.Sprint("v", v), v == 0, text(c))
		}
	}
	for _, h := range slices.Concat(w.groups[:len(teams)], w.holders) {
		attached := []string{}
		for _, p := range h.attached {
			attached = append(attached, policyARN(p))
		}
		kind, name, _ := strings.Cut(strings.TrimPrefix(h.arn, acct), "/")
		map[string]func(*testing.T, *sql.DB, string, ...string) string{"user": user, "role": role, "group": group}[kind](t, db, name, attached...)
		for i, c := range h.inline {
			exec(t, db, `UPDATE iam_`+kind+` SET inline_policies = json_insert(coalesce(inline_policies, '[]'), '$[#]', json_object('PolicyName', ?, 'PolicyDocument', ?)) WHERE arn = ?`, fmt.Sprint("i", i), text(c), h.arn)
		}
		if h.boundary >= 0 {
			setBoundary(t, db, "iam_"+kind, h.arn, policyARN(h.boundary))
		}
		if h.kind == "Role" {
			trust := trustAWS(h.trusted)
			if h.trusted == function {
				trust = trusts(`"` + function + `"`)
			}
			exec(t, db, `UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, trust, h.arn)
		}
		for _, g := range h.groups {
			member(t, db, h.arn, teams[g])
		}
	}
}

func TestAgainstBruteForce(t *testing.T) {
	const worlds, shards = 2000, 8
	defer debug.SetGCPercent(debug.SetGCPercent(1000)) // else most of the time goes there
	var mu sync.Mutex
	count := map[string]int{}
	checked := slices.Concat(slices.Collect(maps.Keys(fields)), slices.Collect(maps.Keys(longer)))
	t.Run("worlds", func(t *testing.T) {
		for shard := range uint64(shards) {
			t.Run(fmt.Sprint(shard), func(t *testing.T) {
				t.Parallel()
				db := newDB(t)
				for seed := shard; seed < worlds; seed += shards {
					w := randomWorld(rand.New(rand.NewPCG(seed, 1)))
					all, ok := w.openAll()
					if !ok {
						mu.Lock()
						count["too big"]++
						mu.Unlock()
						continue
					}
					w.store(t, db)
					s, err := Transform(context.Background(), db, Options{})
					if err != nil {
						t.Fatal(err)
					}
					// With too few steps a path is still open, and says so. What it
					// names is still true.
					few := transformed(t, db, 1<<(4+seed/shards%16))
					for i, h := range w.holders {
						want := all[i]
						for _, field := range checked {
							slices.Sort(want[field])
							got := targets(t, few, h.arn, field)
							if newTargets(few, h.arn, field) != nil {
								got = append(got, "new")
							}
							unsettled := slices.ContainsFunc(few.Evidence(h.arn, field), func(g Grant) bool { return strings.Contains(g.Latent, notWorkedOut) })
							if !unsettled && !slices.Equal(got, want[field]) || slices.ContainsFunc(got, func(t string) bool { return !slices.Contains(want[field], t) }) {
								t.Fatalf("seed %d: %s %s: %q with too few steps (unsettled: %t), brute force says %q\n%s", seed, h.arn, field, got, unsettled, want[field], w)
							}
							if unsettled {
								mu.Lock()
								count["unsettled"]++
								mu.Unlock()
							}
						}
						for _, field := range checked {
							got := targets(t, s, h.arn, field)
							if names := newTargets(s, h.arn, field); names != nil {
								got = append(got, "new")
								for _, name := range names {
									if !slices.Contains(want[field+" name"], alike(name)) {
										t.Fatalf("seed %d: %s %s: %s, brute force has %q\n%s", seed, h.arn, field, name, want[field+" name"], w)
									}
								}
							}
							if !slices.Equal(got, want[field]) {
								t.Fatalf("seed %d: %s %s: %q, brute force says %q\n%s", seed, h.arn, field, got, want[field], w)
							}
						}
						mu.Lock()
						for name, list := range want {
							if strings.HasSuffix(name, " name") {
								continue
							}
							count[name] += len(list)
						}
						mu.Unlock()
						if !w.follow(h, want) {
							mu.Lock()
							count["too far to follow"]++
							mu.Unlock()
							continue
						}
						mu.Lock()
						count["admin"] += len(want["admin"])
						mu.Unlock()
						for field, to := range reachesOf(t, few, h.arn) {
							if !slices.Contains(checked, field) {
								continue
							}
							cut := slices.ContainsFunc(few.Evidence(h.arn, field), func(g Grant) bool { return strings.Contains(g.Latent, notWorkedOut) })
							if to == "admin" && want["any admin"] == nil && !slices.Contains(want["admin"], field) || cut && to != "admin" && to != "unknown" {
								t.Fatalf("seed %d: %s %s reaches %s with too few steps (unsettled: %t), brute force has an admin for %q, any: %q\n%s", seed, h.arn, field, to, cut, want["admin"], want["any admin"], w)
							}
						}
						for field, f := range escalation(t, s, h.arn) {
							data, _ := f["stored_data"].(string)
							arn, _, _ := strings.Cut(data, " may ")
							known := slices.ContainsFunc(w.holders, func(o holder) bool { return o.arn == arn })
							if f["reaches"] != "unknown" || !slices.Contains(checked, field) || field == "add_user_to_group" {
								continue
							}
							if known && !slices.Contains(want["may read "+field], arn) || data == "" && want["reads "+field] != nil {
								t.Fatalf("seed %d: %s %s: stored_data %q, brute force has %q\n%s", seed, h.arn, field, data, want["reads "+field], w)
							}
							if data != "" {
								mu.Lock()
								count["stored data"]++
								mu.Unlock()
							}
						}
						says := reachesOf(t, s, h.arn)
						full := slices.Contains(slices.Collect(maps.Values(says)), "admin")
						if want["any admin"] != nil && !full {
							t.Fatalf("seed %d: %s can become an admin, and no path says so: %v\n%s", seed, h.arn, says, w)
						}
						blocked := h.boundary >= 0 || slices.ContainsFunc(w.parts(h, nil, nil), func(p part) bool {
							return hasADeny(p.text) || p.policy >= 0 && slices.ContainsFunc(w.policies[p.policy], hasADeny)
						})
						for _, field := range checked {
							got, admin := says[field] == "admin", slices.Contains(want["admin"], field)
							if got == admin || field == "add_user_to_group" && blocked && admin {
								continue
							}
							if got && want["any admin"] != nil && want["admin"] == nil { // only with another path
								mu.Lock()
								count["together"]++
								mu.Unlock()
								continue
							}
							t.Fatalf("seed %d: %s %s reaches %q, brute force has an admin for %q, any: %q\n%s", seed, h.arn, field, says[field], want["admin"], want["any admin"], w)
						}
					}
				}
			})
		}
	})
	if n := count["too big"]; n > worlds/10 {
		t.Errorf("%d of %d accounts were too big", n, worlds)
	}
	if n := count["too far to follow"]; n > worlds*len(slices.Concat(users, roles))/10 {
		t.Errorf("the ends of %d users and roles were not checked", n)
	}
	t.Logf("open targets: %v", count)
	if n := count["stored data"]; !t.Failed() && n < worlds/40 {
		t.Errorf("stored data: only %d paths", n)
	}
	for _, name := range append(checked, "removal", "new", "unsettled", "admin") {
		if !t.Failed() && count[name] < worlds/20 {
			t.Errorf("%s: only %d targets", name, count[name])
		}
	}
}

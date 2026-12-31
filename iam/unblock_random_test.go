package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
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
	return (c.act == act || c.act == "*" || c.act == "iam:*" && strings.HasPrefix(act, "iam:")) && (c.res == "*" || c.res == res)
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
	// fields has the action of each path that is checked. Each of them can be
	// what a principal may do, and so can the others.
	fields = map[string]string{"create_access_key": "iam:CreateAccessKey", "add_user_to_group": "iam:AddUserToGroup",
		"update_trust_policy": "iam:UpdateAssumeRolePolicy", "attach_role_policy": "iam:AttachRolePolicy", "put_role_policy": "iam:PutRolePolicy", "assume_role": "sts:AssumeRole"}
	removals = strings.Fields(`iam:DetachUserPolicy iam:DeleteUserPolicy iam:DeleteUserPermissionsBoundary iam:PutUserPermissionsBoundary
		iam:DetachRolePolicy iam:DeleteRolePolicy iam:DeleteRolePermissionsBoundary iam:PutRolePermissionsBoundary
		iam:DetachGroupPolicy iam:DeleteGroupPolicy iam:RemoveUserFromGroup iam:SetDefaultPolicyVersion iam:CreatePolicyVersion
		iam:PutUserPolicy iam:PutGroupPolicy iam:AttachUserPolicy iam:AttachGroupPolicy`)
	plain    = strings.Fields(`s3:GetObject s3:PutObject sts:AssumeRole`)
	services = strings.Fields(`iam:PassRole lambda:CreateFunction lambda:InvokeFunction lambda:UpdateFunctionCode`)
)

func policyARN(i int) string { return fmt.Sprintf("%spolicy/m%d", acct, i) }

// everyAction and everyResource have one that no clause names, for what only a *
// covers.
func everyAction() []string {
	out := slices.Concat(removals, plain, services, []string{"iam:Other", "x:Other"})
	for _, a := range fields {
		out = append(out, a)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func everyResource() []string {
	return slices.Concat(users, roles, teams, []string{policyARN(0), policyARN(1), policyARN(2), policyARN(3), "arn:other"})
}

func randomWorld(r *rand.Rand) world {
	one := func(list []string) string { return list[r.IntN(len(list))] }
	var paths []string
	for _, f := range []string{"create_access_key", "add_user_to_group", "update_trust_policy", "attach_role_policy", "put_role_policy"} {
		paths = append(paths, fields[f])
	}
	powers := func(n int) (out []clause) {
		for range r.IntN(n + 1) {
			c := clause{act: one(slices.Concat(removals, removals, paths, paths, services, services)), res: "*"}
			if r.Float64() < .3 && strings.HasPrefix(c.act, "iam:") {
				c.res = one(everyResource())
			}
			out = append(out, c)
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
			out = append(out, clause{deny: true, act: one(slices.Concat(paths, removals)), res: "*"})
		}
		if r.Float64() < .2 {
			out = append(out, clause{act: "iam:*", res: "*"})
		}
		return out
	}
	w := world{}
	for range 4 { // the last one can only be a boundary
		versions := [][]clause{mixed()}
		for r.Float64() < .3 && len(versions) < 3 {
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

// view is what a holder has in one state.
type view struct {
	holder
	rights []clause
	bound  []clause
	free   bool // without a boundary
	named  []clause
	past   []*view // the states before it, and itself
	how    []int   // what became of each part
	key    string
	masks  []uint16 // by action: the resources that it may do it on
}

var actionAt, resourceAt = places(everyAction()), places(everyResource())

func places(list []string) map[string]int {
	out := map[string]int{}
	for i, x := range list {
		out[x] = i
	}
	return out
}

func (v *view) all() []uint16 {
	if v.masks == nil {
		v.masks = make([]uint16, len(actionAt))
		for act, i := range actionAt {
			for res, j := range resourceAt {
				if allowed(v.rights, act, res) && (v.free || allowed(v.bound, act, res)) && !denies(v.bound, act, res) {
					v.masks[i] |= 1 << j
				}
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
		v := &view{holder: h, free: true, how: how, key: fmt.Sprint(how)}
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
					move("iam:RemoveUserFromGroup", teams[p.group], func(how []int) {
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

// together says what at least one of these may do.
func together(views []*view) func(act, res string) bool {
	masks := make([]uint16, len(actionAt))
	for _, v := range views {
		for i, m := range v.all() {
			masks[i] |= m
		}
	}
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
func (w world) stronger(first, now *view) map[string]bool {
	can := together(now.past)
	move := func(_ *view, act, res string) bool { return can(act, res) }
	out, edges := map[string]bool{}, map[string][]string{}
	for _, h := range w.holders {
		if h.arn == first.arn {
			continue
		}
		out[h.arn] = w.raised(h, nil, can)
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
	for _, g := range w.groups {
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

// actors lists who now can come to act as, until it has every role that matters.
func (w world) actors(now *view) map[string]bool {
	as, itself := map[string][]*view{now.arn: now.past}, together(now.past)
	extra := map[string]bool{} // what others gave: a group or everything
	missing := func(r string) bool { return as[r] == nil && !fixed(r) }
	for size, given := 0, 0; slices.ContainsFunc(roles, missing); {
		var all []*view
		for _, views := range as {
			all = append(all, views...)
		}
		if len(all) == size && len(extra) == given {
			break
		}
		size, given = len(all), len(extra)
		can := together(all)
		for _, h := range w.holders {
			for _, v := range all {
				ok := v.may("iam:CreateAccessKey", h.arn)
				if h.kind == "Role" {
					ok = v.assumes(h) || v.may("iam:UpdateAssumeRolePolicy", h.arn) && !fixed(h.arn)
					if h.trusted == function {
						ok = ok || v.may("lambda:UpdateFunctionCode", "arn:other") ||
							v.may("iam:PassRole", h.arn) && v.may("lambda:CreateFunction", "arn:other") && v.may("lambda:InvokeFunction", "arn:other")
					}
				}
				if ok && as[h.arn] == nil {
					as[h.arn] = w.views(h, nil, nil, false, nil, false, func(*view, string, string) bool { return false })
				}
			}
			if as[h.arn] == nil {
				continue
			}
			joins := [][]int{nil}
			for g, team := range teams {
				if h.kind == "User" && !slices.Contains(h.groups, g) && can("iam:AddUserToGroup", team) {
					for _, j := range joins {
						joins = append(joins, append(slices.Clone(j), g))
					}
				}
			}
			seen := map[string]bool{}
			var views []*view
			var from []int
			if h.arn == now.arn {
				from = now.how
			}
			for _, joined := range joins {
				var more []clause
				if w.raised(h, joined, can) {
					more = []clause{{act: "*", res: "*"}}
				}
				extra[fmt.Sprint(h.arn, joined, more)] = true
				for _, v := range w.views(h, joined, more, false, from, false, func(_ *view, act, res string) bool {
					return can(act, res) && (h.arn != now.arn || !itself(act, res))
				}) {
					if key := fmt.Sprint(joined, more, v.key); !seen[key] {
						seen[key] = true
						views = append(views, v)
					}
				}
			}
			if h.arn == now.arn {
				views = append(slices.Clone(now.past), views...)
			}
			as[h.arn] = views
		}
	}
	out := map[string]bool{}
	for arn := range as {
		out[arn] = true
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
		does := func(act, res string) bool {
			return slices.ContainsFunc(now.past, func(v *view) bool {
				return v.may(act, res) && slices.ContainsFunc(v.named, func(c clause) bool { return c.hits(act, res) })
			})
		}
		known := func(field, arn string) bool { return slices.Contains(out[field], arn) } // in a state before
		stronger := sync.OnceValue(func() map[string]bool { return w.stronger(states[0], now) })
		actors := sync.OnceValue(func() map[string]bool { return w.actors(now) })
		for _, t := range slices.Concat(w.groups, w.holders) {
			switch {
			case t.kind == "User":
				if t.arn != h.arn && !known("create_access_key", t.arn) && does("iam:CreateAccessKey", t.arn) && stronger()[t.arn] {
					add("create_access_key", t.arn, i)
				}
			case t.kind == "Group":
				g := slices.Index(teams, t.arn)
				if !slices.Contains(h.groups, g) && !known("add_user_to_group", t.arn) && does("iam:AddUserToGroup", t.arn) && stronger()[t.arn] {
					add("add_user_to_group", t.arn, i)
				}
			default:
				if t.arn != h.arn && !known("assume_role", t.arn) && slices.ContainsFunc(now.past, func(v *view) bool {
					return v.assumes(t) && (t.trusted == h.arn || slices.ContainsFunc(v.named, func(c clause) bool { return c.hits("sts:AssumeRole", t.arn) }))
				}) && stronger()[t.arn] {
					add("assume_role", t.arn, i)
				}
				if fixed(t.arn) {
					continue
				}
				if t.arn != h.arn && !known("update_trust_policy", t.arn) && does("iam:UpdateAssumeRolePolicy", t.arn) && stronger()[t.arn] {
					add("update_trust_policy", t.arn, i)
				}
				for _, f := range []string{"attach_role_policy", "put_role_policy"} {
					if !known(f, t.arn) && does(fields[f], t.arn) && actors()[t.arn] {
						add(f, t.arn, i)
					}
				}
			}
		}
	}
	return out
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
	for _, h := range slices.Concat(w.groups, w.holders) {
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
	var mu sync.Mutex
	count := map[string]int{}
	t.Run("worlds", func(t *testing.T) {
		for shard := range uint64(shards) {
			t.Run(fmt.Sprint(shard), func(t *testing.T) {
				t.Parallel()
				db := newDB(t)
				for seed := shard; seed < worlds; seed += shards {
					w := randomWorld(rand.New(rand.NewPCG(seed, 1)))
					w.store(t, db)
					s, err := Transform(context.Background(), db, Options{})
					if err != nil {
						t.Fatal(err)
					}
					for _, h := range w.holders {
						want := w.open(h)
						for field := range fields {
							slices.Sort(want[field])
							if got := targets(t, s, h.arn, field); !slices.Equal(got, want[field]) {
								t.Fatalf("seed %d: %s %s: %q, brute force says %q\n%+v", seed, h.arn, field, got, want[field], w)
							}
						}
						mu.Lock()
						for name, list := range want {
							count[name] += len(list)
						}
						mu.Unlock()
					}
				}
			})
		}
	})
	t.Logf("open targets: %v", count)
	for _, name := range append(slices.Collect(maps.Keys(fields)), "removal") {
		if !t.Failed() && count[name] < worlds/20 {
			t.Errorf("%s: only %d targets", name, count[name])
		}
	}
}

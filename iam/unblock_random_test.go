package iam

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// A small random account, and a brute force that shares no code with the
// package: it tries every state that u's moves can bring a target to.
var atoms = []string{"s3:GetObject", "s3:PutObject", "sts:AssumeRole"}

// bits is a set of atoms.
type bits uint8

type rule struct{ allow, deny bits }

type holder struct {
	arn      string
	inline   []rule
	attached []int // policies
	groups   []int // of a user
	boundary int   // a policy, -1 for none
	trusted  []string
}

type world struct {
	policies [][]rule // versions, the first is the default
	groups   []holder
	holders  []holder          // u, bob and the roles
	may      map[string]string // u's action: "*" or one ARN
}

var blockActions = strings.Fields(`DetachUserPolicy DeleteUserPolicy DeleteUserPermissionsBoundary PutUserPermissionsBoundary
	DetachRolePolicy DeleteRolePolicy DeleteRolePermissionsBoundary PutRolePermissionsBoundary
	DetachGroupPolicy DeleteGroupPolicy RemoveUserFromGroup SetDefaultPolicyVersion SetDefaultPolicyVersion CreatePolicyVersion PutUserPolicy PutRolePolicy PutGroupPolicy`)

func policyARN(i int) string { return fmt.Sprintf("%spolicy/m%d", acct, i) }

func randomWorld(r *rand.Rand) world {
	some := func(chance float64) (b bits) {
		for i := range atoms {
			if r.Float64() < chance {
				b |= 1 << i
			}
		}
		return b
	}
	random := func() rule { return rule{some(.4), some(.35)} }
	hold := func(arn string) holder {
		h := holder{arn: arn, boundary: -1}
		for i := range 4 {
			if r.Float64() < .4 {
				h.attached = append(h.attached, i)
			}
		}
		if r.Float64() < .5 {
			h.inline = append(h.inline, random())
		}
		if !strings.Contains(arn, ":group/") && r.Float64() < .3 {
			h.boundary = r.IntN(4)
		}
		return h
	}
	w := world{may: map[string]string{}}
	for range 5 { // the last one can only be u's boundary
		versions := []rule{random()}
		for r.Float64() < .5 && len(versions) < 3 {
			versions = append(versions, random())
		}
		w.policies = append(w.policies, versions)
	}
	w.groups = []holder{hold(acct + "group/g0"), hold(acct + "group/g1")}
	u, bob := acct+"user/u", acct+"user/bob"
	names := []string{bob, acct + "role/r0", acct + "role/r1", acct + "root"}
	w.holders = []holder{{arn: u, boundary: -1, inline: []rule{{some(.4), some(.15)}}}, hold(bob), hold(names[1]), hold(names[2])}
	if r.Float64() < .3 {
		w.holders[0].attached = []int{r.IntN(4)}
	}
	if r.Float64() < .3 {
		w.holders[0].boundary = 4
	}
	for g := range w.groups {
		if r.Float64() < .5 {
			w.holders[1].groups = append(w.holders[1].groups, g)
		}
	}
	for i := 2; i < 4; i++ {
		w.holders[i].trusted = []string{names[r.IntN(4)]}
	}
	all := []string{bob, names[1], names[2], w.groups[0].arn, w.groups[1].arn, policyARN(0), policyARN(1), policyARN(2), policyARN(3)}
	for range r.IntN(4) {
		a := blockActions[r.IntN(len(blockActions))]
		w.may[a] = "*"
		if r.Float64() < .3 {
			w.may[a] = all[r.IntN(len(all))]
		}
	}
	return w
}

func (w world) can(action, resource string) bool {
	return w.may[action] == "*" || w.may[action] == resource
}

// states calls see with what h's policies allow and deny and its boundary
// allows, for every state u can bring h to, or only as it is with still. If h
// joins a group first, u changes only the group's policies.
func (w world) states(h holder, joined *holder, still bool, see func(allowed, denied, bound bits)) {
	kind := "User"
	if strings.Contains(h.arn, ":role/") {
		kind = "Role"
	}
	type part struct {
		policy     int // -1: inline
		rule       rule
		group      int // -1: h's own
		removable  bool
		isBoundary bool
	}
	var parts []part
	add := func(o holder, kind string, group int, fixed bool) {
		for _, p := range o.attached {
			parts = append(parts, part{policy: p, group: group, removable: !fixed && w.can("Detach"+kind+"Policy", o.arn)})
		}
		for _, r := range o.inline {
			parts = append(parts, part{policy: -1, rule: r, group: group, removable: !fixed && w.can("Delete"+kind+"Policy", o.arn)})
		}
	}
	fixed := still || joined != nil
	add(h, kind, -1, fixed)
	for _, g := range h.groups {
		add(w.groups[g], "Group", g, fixed)
	}
	switchable := map[int]bool{}
	for _, p := range parts {
		switchable[p.policy] = !fixed
	}
	if joined != nil {
		add(*joined, "Group", -1, still)
		for _, p := range joined.attached {
			switchable[p] = !still
		}
	}
	if h.boundary >= 0 {
		b := policyARN(h.boundary)
		parts = append(parts, part{policy: h.boundary, group: -1, isBoundary: true, removable: !fixed &&
			(w.can("Delete"+kind+"PermissionsBoundary", h.arn) || w.can("Put"+kind+"PermissionsBoundary", h.arn) || w.can("CreatePolicyVersion", b))})
		switchable[h.boundary] = switchable[h.boundary] || !fixed
	}
	version := make([]int, len(w.policies))
	out := map[int]bool{} // groups that h has left
	gone := make([]bool, len(parts))
	eval := func() {
		var allowed, denied bits
		bound := bits(255)
		for i, p := range parts {
			if gone[i] || out[p.group] {
				continue
			}
			r := p.rule
			if p.policy >= 0 {
				r = w.policies[p.policy][version[p.policy]]
			}
			denied |= r.deny
			if p.isBoundary {
				bound = r.allow
			} else {
				allowed |= r.allow
			}
		}
		see(allowed, denied, bound)
	}
	var removals func(i int)
	removals = func(i int) {
		if i == len(parts) {
			eval()
			return
		}
		removals(i + 1)
		if parts[i].removable {
			gone[i] = true
			removals(i + 1)
			gone[i] = false
		}
	}
	var leave func(gs []int)
	leave = func(gs []int) {
		if len(gs) == 0 {
			removals(0)
			return
		}
		leave(gs[1:])
		if !fixed && w.can("RemoveUserFromGroup", w.groups[gs[0]].arn) {
			out[gs[0]] = true
			leave(gs[1:])
			out[gs[0]] = false
		}
	}
	var choose func(p int)
	choose = func(p int) {
		if p == len(w.policies) {
			leave(h.groups)
			return
		}
		for v := range w.policies[p] {
			if v == 0 || switchable[p] && w.can("SetDefaultPolicyVersion", policyARN(p)) {
				version[p] = v
				choose(p + 1)
			}
		}
		version[p] = 0
	}
	choose(0)
}

// raised reports whether u can add any permission to h itself.
func (w world) raised(h holder, kind string) bool {
	ok := w.can("Put"+kind+"Policy", h.arn)
	for _, p := range h.attached {
		ok = ok || w.can("CreatePolicyVersion", policyARN(p))
	}
	for _, g := range h.groups {
		ok = ok || w.raised(w.groups[g], "Group")
	}
	return ok
}

// stronger lists the targets that can come to give u more than it has.
func (w world) stronger() map[string]bool {
	u := w.holders[0]
	var mine bits
	w.states(u, nil, true, func(a, d, b bits) { mine = a &^ d & b })
	out := map[string]bool{}
	edges := map[string][]string{}
	for i, h := range w.holders[1:] {
		out[h.arn] = w.raised(h, []string{"User", "Role", "Role"}[i])
		w.states(h, nil, false, func(a, d, b bits) {
			if a&^d&b&^mine != 0 {
				out[h.arn] = true
			}
			const sts = 1 << 2
			for _, r := range w.holders[2:] {
				named := r.trusted[0] == h.arn && d&sts == 0 && (i == 0 || b&sts != 0)
				if r.arn != h.arn && (named || r.trusted[0] == acct+"root" && a&^d&b&sts != 0) {
					edges[h.arn] = append(edges[h.arn], r.arn)
				}
			}
		})
	}
	for range w.holders {
		for from, to := range edges {
			out[from] = out[from] || slices.ContainsFunc(to, func(r string) bool { return out[r] })
		}
	}
	for _, g := range w.groups {
		out[g.arn] = w.raised(g, "Group")
		w.states(u, &g, false, func(a, d, b bits) { out[g.arn] = out[g.arn] || a&^d&b&^mine != 0 })
	}
	return out
}

func (r rule) doc(more string) string {
	var s []string
	for _, e := range []struct {
		effect string
		set    bits
	}{{"Allow", r.allow}, {"Deny", r.deny}} {
		for i, a := range atoms {
			if e.set&(1<<i) != 0 {
				s = append(s, `{"Effect":"`+e.effect+`","Action":"`+a+`","Resource":"*"}`)
			}
		}
	}
	if more != "" {
		s = append(s, more)
	}
	return `{"Statement":[` + strings.Join(s, ",") + `]}`
}

// store writes w to db. Every policy that bounds u allows it all of iam.
func (w world) store(t *testing.T, db *sql.DB) {
	const free = `{"Effect":"Allow","Action":"iam:*","Resource":"arn:aws:iam::000000000000:*"}`
	for table := range Tables {
		if table != "_snapshot_meta" {
			exec(t, db, `DELETE FROM `+table)
		}
	}
	for i, versions := range w.policies {
		more := ""
		if i == w.holders[0].boundary {
			more = free
		}
		managed(t, db, fmt.Sprint("m", i), versions[0].doc(more))
		for v, r := range versions {
			addVersion(t, db, policyARN(i), fmt.Sprint("v", v), v == 0, r.doc(more))
		}
	}
	for _, h := range slices.Concat(w.groups, w.holders) {
		var attached []string
		for _, p := range h.attached {
			attached = append(attached, policyARN(p))
		}
		kind, name, _ := strings.Cut(strings.TrimPrefix(h.arn, acct), "/")
		map[string]func(*testing.T, *sql.DB, string, ...string) string{"user": user, "role": role, "group": group}[kind](t, db, name, attached...)
		for _, r := range h.inline {
			more := ""
			if name == "u" {
				s := []string{`{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:AddUserToGroup","iam:UpdateAssumeRolePolicy"],"Resource":"*"}`}
				for a, on := range w.may {
					s = append(s, `{"Effect":"Allow","Action":"iam:`+a+`","Resource":"`+on+`"}`)
				}
				more = strings.Join(s, ",")
			}
			inline(t, db, "iam_"+kind, h.arn, r.doc(more))
		}
		if h.boundary >= 0 {
			setBoundary(t, db, "iam_"+kind, h.arn, policyARN(h.boundary))
		}
		if h.trusted != nil {
			exec(t, db, `UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, trustAWS(h.trusted[0]), h.arn)
		}
		var groups []string
		for _, g := range h.groups {
			groups = append(groups, w.groups[g].arn)
		}
		if groups != nil {
			member(t, db, h.arn, groups...)
		}
	}
}

func TestUnblockAgainstBruteForce(t *testing.T) {
	const worlds = 1000
	db := newDB(t)
	opened := 0 // only because of a move
	for seed := range uint64(worlds) {
		w := randomWorld(rand.New(rand.NewPCG(seed, 1)))
		w.store(t, db)
		s, err := Transform(context.Background(), db, Options{})
		if err != nil {
			t.Fatal(err)
		}
		want := w.stronger()
		still := w
		still.may = nil
		before := still.stronger()
		for _, h := range slices.Concat(w.groups, w.holders[1:]) {
			field := "update_trust_policy"
			switch {
			case strings.Contains(h.arn, ":user/"):
				field = "create_access_key"
			case strings.Contains(h.arn, ":group/"):
				field = "add_user_to_group"
			}
			if want[h.arn] && !before[h.arn] {
				opened++
			}
			if got := slices.Contains(targets(t, s, acct+"user/u", field), h.arn); got != want[h.arn] {
				t.Fatalf("seed %d: %s gives more: %v, brute force says %v\n%+v", seed, h.arn, got, want[h.arn], w)
			}
		}
	}
	if opened < worlds/10 {
		t.Errorf("only %d targets were opened by a move", opened)
	}
	t.Logf("%d targets opened by a move", opened)
}

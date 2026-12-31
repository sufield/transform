package iam

import (
	"database/sql"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The principal can take off its own Deny or boundary, and then create a key for
// bob, who has more access.
func TestOwnBlockThatThePrincipalCanRemove(t *testing.T) {
	const u, team, pol = acct + "user/u", acct + "group/team", acct + "policy/"
	const key = "iam:CreateAccessKey"
	stmt := func(effect, action, resource string) string {
		return `{"Effect":"` + effect + `","Action":["` + strings.ReplaceAll(action, " ", `","`) + `"],"Resource":"` + resource + `"}`
	}
	may := func(action, on string) string { return policyDoc("", stmt("Allow", action, on)) }
	denies := func(action string) string { return policyDoc("", stmt("Deny", action, "*")) }
	line := func(action, resource, does string) string {
		return "the principal can iam:" + action + " on " + resource + ", which " + does
	}
	const itsDeny, itsBoundary = "removes its own Deny", "removes its own permissions boundary"
	type setup = func(t *testing.T, db *sql.DB)
	inTeam := func(attached, inlined string) setup {
		return func(t *testing.T, db *sql.DB) {
			var arns []string
			if attached != "" {
				arns = []string{managed(t, db, "team", attached)}
			}
			g := group(t, db, "team", arns...)
			if inlined != "" {
				inline(t, db, "iam_group", g, inlined)
			}
			member(t, db, u, g)
		}
	}
	versions := func(name string, docs ...string) setup { // the first is the default
		return func(t *testing.T, db *sql.DB) {
			for i, d := range docs {
				addVersion(t, db, pol+name, fmt.Sprint("v", i), i == 0, d)
			}
		}
	}
	bound := func(d string, versions ...string) setup {
		return func(t *testing.T, db *sql.DB) {
			setBoundary(t, db, "iam_user", u, managed(t, db, "b", d))
			for i, v := range versions {
				addVersion(t, db, pol+"b", fmt.Sprint("v", i), i == 0, v)
			}
		}
	}
	for _, c := range []struct {
		name     string
		attached []string // u's policies, beside the Allow of the action
		inline   string
		setup    setup
		want     []string // permission_delta; nil: closed
	}{
		{name: "inline: may delete it", attached: []string{may("iam:DeleteUserPolicy", u)}, inline: denies(key), want: []string{line("DeleteUserPolicy", u, itsDeny)}},
		{name: "inline: the Deny covers that too", attached: []string{may("iam:DeleteUserPolicy", u)}, inline: denies(key + " iam:DeleteUserPolicy")},
		{name: "inline: may not", inline: denies(key)},
		{name: "inline: may, of another user", attached: []string{may("iam:DeleteUserPolicy", acct+"user/bob")}, inline: denies(key)},
		{name: "inline: may write it anew", attached: []string{may("iam:PutUserPolicy", u)}, inline: denies(key), want: []string{line("PutUserPolicy", u, "replaces its own Deny")}},
		{name: "inline: the permission is beside the Deny", inline: policyDoc("", stmt("Allow", "iam:DeleteUserPolicy", u), stmt("Deny", key, "*")), want: []string{line("DeleteUserPolicy", u, itsDeny)}},
		{name: "attached: detach", attached: []string{may("iam:DetachUserPolicy", u), denies(key)}, want: []string{line("DetachUserPolicy", u, itsDeny)}},
		{name: "attached: delete doesn't", attached: []string{may("iam:DeleteUserPolicy", u), denies(key)}},
		{name: "attached: a new version", attached: []string{may("iam:CreatePolicyVersion", pol+"u2"), denies(key)}, want: []string{line("CreatePolicyVersion", pol+"u2", itsDeny)}},
		{name: "attached: another version", attached: []string{may("iam:SetDefaultPolicyVersion", pol+"u2"), denies(key)}, setup: versions("u2", denies(key), may("sqs:*", "arn:x")), want: []string{line("SetDefaultPolicyVersion", pol+"u2", itsDeny)}},
		{name: "attached: another version, it blocks too", attached: []string{may("iam:SetDefaultPolicyVersion", pol+"u2"), denies(key)}, setup: versions("u2", denies(key), denies("iam:Create*"))},
		{name: "attached: the versions aren't known", attached: []string{may("iam:SetDefaultPolicyVersion", pol+"u2"), denies(key)}, want: []string{line("SetDefaultPolicyVersion", pol+"u2", itsDeny)}},

		{name: "one after the other", attached: []string{may("iam:DeleteUserPolicy iam:DetachUserPolicy", u), denies(key)}, inline: denies("iam:DetachUserPolicy"),
			want: []string{line("DeleteUserPolicy", u, itsDeny), line("DetachUserPolicy", u, itsDeny)}},
		{name: "each blocks the other's removal", attached: []string{may("iam:DeleteUserPolicy iam:DetachUserPolicy", u), denies(key + " iam:DeleteUserPolicy")}, inline: denies("iam:DetachUserPolicy")},
		{name: "one of two can go", attached: []string{may("iam:DetachUserPolicy", u), denies(key)}, inline: denies(key)},
		{name: "a Deny that blocks nothing here isn't named", attached: []string{may("iam:DeleteUserPolicy iam:DetachUserPolicy", u), denies(key)}, inline: denies("sqs:*"), want: []string{line("DetachUserPolicy", u, itsDeny)}},
		{name: "the permission for the second goes with the first", attached: []string{may("iam:DeleteUserPolicy", u), denies(key)}, inline: policyDoc("", stmt("Allow", "iam:DetachUserPolicy", u), stmt("Deny", "iam:DetachUserPolicy", "*"))},

		{name: "group: leave it", attached: []string{may("iam:RemoveUserFromGroup", team)}, setup: inTeam(denies(key), ""), want: []string{line("RemoveUserFromGroup", team, itsDeny)}},
		{name: "group: detach", attached: []string{may("iam:DetachGroupPolicy", team)}, setup: inTeam(denies(key), ""), want: []string{line("DetachGroupPolicy", team, itsDeny)}},
		{name: "group: delete", attached: []string{may("iam:DeleteGroupPolicy", team)}, setup: inTeam("", denies(key)), want: []string{line("DeleteGroupPolicy", team, itsDeny)}},
		{name: "group: write it anew", attached: []string{may("iam:PutGroupPolicy", team)}, setup: inTeam("", denies(key)), want: []string{line("PutGroupPolicy", team, "replaces its own Deny")}},
		{name: "group: leave it, a second Deny is u's own", attached: []string{may("iam:RemoveUserFromGroup", team), denies(key)}, setup: inTeam(denies(key), "")},

		{name: "boundary: delete", attached: []string{may("iam:DeleteUserPermissionsBoundary", u)}, setup: bound(may("iam:DeleteUserPermissionsBoundary", "*")), want: []string{line("DeleteUserPermissionsBoundary", u, itsBoundary)}},
		{name: "boundary: it doesn't allow that", attached: []string{may("iam:DeleteUserPermissionsBoundary", u)}, setup: bound(may("s3:*", "*"))},
		{name: "boundary: put", attached: []string{may("iam:PutUserPermissionsBoundary", u)}, setup: bound(may("iam:Put*", "*")), want: []string{line("PutUserPermissionsBoundary", u, "replaces its own permissions boundary")}},
		{name: "boundary: a new version", attached: []string{may("iam:CreatePolicyVersion", pol+"b")}, setup: bound(may("iam:CreatePolicyVersion", "*")), want: []string{line("CreatePolicyVersion", pol+"b", "changes its own permissions boundary")}},
		{name: "boundary: another version", attached: []string{may("iam:SetDefaultPolicyVersion", pol+"b")}, setup: bound(may("iam:Set*", "*"), may("iam:Set*", "*"), may("iam:*", "*")), want: []string{line("SetDefaultPolicyVersion", pol+"b", "changes its own permissions boundary")}},
		{name: "boundary: another version, as narrow", attached: []string{may("iam:SetDefaultPolicyVersion", pol+"b")}, setup: bound(may("iam:Set*", "*"), may("iam:Set*", "*"), may("s3:*", "*"))},
		{name: "boundary: its Deny", attached: []string{may("iam:DeleteUserPermissionsBoundary", u)}, setup: bound(policyDoc("", stmt("Allow", "*", "*"), stmt("Deny", key, "*"))), want: []string{line("DeleteUserPermissionsBoundary", u, itsBoundary)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			user(t, db, "bob", managed(t, db, "read", readObjects))
			var arns []string
			for i, d := range append([]string{may(key, "*")}, c.attached...) {
				arns = append(arns, managed(t, db, fmt.Sprint("u", i), d))
			}
			user(t, db, "u", arns...)
			if c.inline != "" {
				inline(t, db, "iam_user", u, c.inline)
			}
			if c.setup != nil {
				c.setup(t, db)
			}
			s := run(t, db)
			want := c.want
			if want != nil {
				why := "s3:GetObject (the principal's policies don't allow all of it)"
				if strings.HasPrefix(c.name, "boundary") && c.name != "boundary: its Deny" {
					why = "s3:GetObject (the principal's permissions boundary doesn't allow all of it)"
				}
				want = append([]string{why}, want...)
				slices.Sort(want)
			}
			if got := deltaOf(t, s, u, "create_access_key"); !slices.Equal(got, want) {
				t.Errorf("permission_delta %q, want %q", got, want)
			}
			for _, g := range s.Evidence(u, "create_access_key") {
				if g.Policy != pol+"u0" || !slices.Equal(g.Targets, []string{acct + "user/bob"}) {
					t.Errorf("grant %+v", g)
				}
			}
		})
	}
}

// An own Deny on everything, that the principal can remove, closes no path: each
// has the grants that it had without the Deny, and permission_delta says how.
func TestOwnDenyOnEveryPath(t *testing.T) {
	account := func(t *testing.T, deny string) (*Snapshot, string) {
		db := newDB(t)
		paths, err := Paths()
		if err != nil {
			t.Fatal(err)
		}
		actions := []string{"iam:DeleteUserPolicy"}
		for _, p := range paths {
			actions = append(actions, p.Actions...)
		}
		u := user(t, db, "u", managed(t, db, "p", statement1(actions...)), withVersions(t, db, "own", readObjects))
		member(t, db, u, group(t, db, "mine"))
		strong(t, db, user(t, db, "bob"))
		strong(t, db, group(t, db, "g"))
		for i, p := range paths {
			if p.Service != "" {
				strong(t, db, target(t, db, p, fmt.Sprint("r", i)))
			}
		}
		if deny != "" {
			inline(t, db, "iam_user", u, `{"Statement":[{"Effect":"Deny",`+deny+`,"Resource":"*"}]}`)
		}
		return run(t, db), u
	}
	paths, _ := Paths()
	free, u := account(t, "")
	if got := free.Fields(u); !slices.Equal(got, Fields(paths)) {
		t.Fatalf("open without a Deny: %q", got)
	}
	freed, _ := account(t, `"NotAction":"iam:DeleteUserPolicy"`)
	line := "the principal can iam:DeleteUserPolicy on " + u + ", which removes its own Deny"
	for _, field := range Fields(paths) {
		if got, want := freed.Evidence(u, field), free.Evidence(u, field); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: grants %+v, want %+v", field, got, want)
		}
		if got := deltaOf(t, freed, u, field); !slices.Contains(got, line) {
			t.Errorf("%s: permission_delta %q", field, got)
		}
		if got := deltaOf(t, free, u, field); slices.Contains(got, line) {
			t.Errorf("%s, without a Deny: permission_delta %q", field, got)
		}
	}
	if closed, _ := account(t, `"Action":"*"`); closed.Fields(u) != nil {
		t.Errorf("the Deny covers its own removal, open: %q", closed.Fields(u))
	}
}

// What is open already says nothing about a removal.
func TestOwnRemovalIsNamedOnlyIfNeeded(t *testing.T) {
	db := newDB(t)
	strong(t, db, user(t, db, "bob"))
	strong(t, db, user(t, db, "carol"))
	u := user(t, db, "u", managed(t, db, "p", statement1("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:DeleteUserPolicy")))
	inline(t, db, "iam_user", u, policyDoc("", `{"Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"`+acct+`user/bob"}`))
	s := run(t, db)
	const secret = "* on arn:aws:s3:::secret/* (the principal's policies don't allow all of it)"
	if got := deltaOf(t, s, u, "create_login_profile"); !slices.Equal(got, []string{secret}) {
		t.Errorf("create_login_profile: %q", got)
	}
	if got, want := deltaOf(t, s, u, "create_access_key"), []string{secret, "the principal can iam:DeleteUserPolicy on " + u + ", which removes its own Deny"}; !slices.Equal(got, want) {
		t.Errorf("create_access_key: %q, want %q", got, want)
	}
	if g := s.Evidence(u, "create_access_key"); len(g) != 1 || !slices.Equal(g[0].Targets, []string{acct + "user/bob", acct + "user/carol"}) {
		t.Errorf("grants %+v, want one with both users", g)
	}
}

// A grant names a statement of the policy as captured, whatever version the
// principal switches to. What only the other version allows is privesc2.
func TestGrantAfterASwitchFitsTheDocument(t *testing.T) {
	const deny, create = `{"Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"*"}`, `{"Effect":"Allow","Action":["iam:CreateAccessKey"],"Resource":"*"}`
	for def, want := range map[string][]int{policyDoc("", deny, create): {1}, policyDoc("", deny): nil} {
		db := newDB(t)
		strong(t, db, user(t, db, "bob"))
		pol := managed(t, db, "p", def)
		addVersion(t, db, pol, "v1", true, def)
		addVersion(t, db, pol, "v2", false, policyDoc("", create))
		u := user(t, db, "u", pol, managed(t, db, "switch", allow("iam:SetDefaultPolicyVersion", "*")))
		s := run(t, db)
		var got []int
		for _, g := range s.Evidence(u, "create_access_key") {
			got = append(got, g.StatementIndex)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: statements %v, want %v", def, got, want)
		}
		if s.Evidence(u, "create_policy_version") == nil {
			t.Errorf("%s: create_policy_version is closed", def)
		}
	}
}

// A role removes its own blocks too.
func TestOwnBlocksOfARole(t *testing.T) {
	db := newDB(t)
	r := role(t, db, "r", managed(t, db, "p", statement1("iam:AttachRolePolicy", "iam:DetachRolePolicy")), managed(t, db, "deny", `{"Statement":[{"Effect":"Deny","Action":"iam:AttachRolePolicy","Resource":"*"}]}`))
	s := run(t, db)
	if got := targets(t, s, r, "attach_role_policy"); !slices.Equal(got, []string{r}) {
		t.Errorf("targets %q, want itself", got)
	}
	if got, want := deltaOf(t, s, r, "attach_role_policy"), []string{"the principal can iam:DetachRolePolicy on " + r + ", which removes its own Deny"}; !slices.Equal(got, want) {
		t.Errorf("permission_delta %q, want %q", got, want)
	}
}

// Who joins a group keeps its own Deny, unless it can remove it.
func TestOwnBlocksWhenJoining(t *testing.T) {
	denyS3 := `{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`
	for _, c := range []struct {
		name  string
		mine  []string
		group string
		open  bool
	}{
		{"it stays", []string{statement1("iam:AddUserToGroup"), denyS3}, readObjects, false},
		{"it can go", []string{statement1("iam:AddUserToGroup", "iam:DetachUserPolicy"), denyS3}, readObjects, true},
		{"it can go, and the group gives nothing", []string{statement1("iam:AddUserToGroup", "iam:DetachUserPolicy"), denyS3}, `{"Statement":[]}`, false},
		{"it hides what the user has itself", []string{statement1("iam:AddUserToGroup", "iam:DetachUserPolicy", "s3:GetObject"), denyS3}, readObjects, false},
		{"join, then remove the Deny and the permission to join", []string{statement1("iam:DetachUserPolicy"), policyDoc("", `{"Effect":"Allow","Action":"iam:AddUserToGroup","Resource":"*"}`, `{"Effect":"Deny","Action":"s3:*","Resource":"*"}`)}, readObjects, true},
	} {
		db := newDB(t)
		var arns []string
		for i, d := range c.mine {
			arns = append(arns, managed(t, db, fmt.Sprint("u", i), d))
		}
		u := user(t, db, "u", arns...)
		group(t, db, "g", managed(t, db, "g", c.group))
		s := run(t, db)
		if g := s.Evidence(u, "add_user_to_group"); (g != nil) != c.open {
			t.Errorf("%s: %+v, want open %v", c.name, g, c.open)
		}
		if got := deltaOf(t, s, u, "add_user_to_group"); c.open && !slices.Contains(got, "the principal can iam:DetachUserPolicy on "+u+", which removes its own Deny") {
			t.Errorf("%s: permission_delta %q", c.name, got)
		}
	}
}

// A policy that the user and the group both have is in one version for both, so
// such a group gives nothing.
func TestJoiningAGroupWithTheSamePolicy(t *testing.T) {
	db := newDB(t)
	old := policyDoc("", `{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}`, `{"Effect":"Deny","Action":"sqs:*","Resource":"*"}`)
	both := managed(t, db, "both", old)
	addVersion(t, db, both, "v1", true, old)
	addVersion(t, db, both, "v2", false, readObjects)
	u := user(t, db, "u", both, managed(t, db, "p", statement1("iam:AddUserToGroup", "iam:SetDefaultPolicyVersion")))
	group(t, db, "g", both)
	if g := run(t, db).Evidence(u, "add_user_to_group"); g != nil {
		t.Errorf("%+v, want none", g)
	}
}

// More Denies than there are states to try: then all of them that can go are gone,
// and each Allow stays.
func TestTooManyOwnBlocksCountAsMore(t *testing.T) {
	for n, open := range map[int]bool{3: false, 12: true} {
		db := newDB(t)
		strong(t, db, user(t, db, "bob"))
		arns := []string{managed(t, db, "may", allow("iam:DetachUserPolicy", "*"))}
		for i := range n { // the Allow of the key goes with its Deny
			arns = append(arns, managed(t, db, fmt.Sprint("both", i), policyDoc("", `{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}`, `{"Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"*"}`)))
		}
		u := user(t, db, "u", arns...)
		if g := run(t, db).Evidence(u, "create_access_key"); (g != nil) != open {
			t.Errorf("%d policies: %+v, want open %v", n, g, open)
		}
	}
}

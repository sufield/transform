package iam

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
)

// can is an Allow of actions, a list with spaces, on resource.
func can(actions, resource string) string {
	return `{"Effect":"Allow","Action":["` + strings.ReplaceAll(actions, " ", `","`) + `"],"Resource":"` + resource + `"}`
}

// onlyIf is can with a Condition.
func onlyIf(actions, resource, condition string) string {
	return strings.TrimSuffix(can(actions, resource), "}") + `,"Condition":` + condition + `}`
}

func cannot(action, resource string) string {
	return `{"Effect":"Deny","Action":"` + action + `","Resource":"` + resource + `"}`
}

// newTargets lists the ARNs that the evidence says don't exist yet.
func newTargets(s *Snapshot, asset, field string) []string {
	var out []string
	for _, g := range s.Evidence(asset, field) {
		if _, rest, ok := strings.Cut(g.Latent, "such as "); ok {
			arn, _, _ := strings.Cut(rest, ", ")
			out = union(out, []string{arn})
		}
	}
	return out
}

// What the principal can create is a target too: a new role that trusts it or a
// service, a new user, a new group.
func TestCreatedTargets(t *testing.T) {
	const r, u, g = acct + "role/", acct + "user/", acct + "group/"
	const lambda = "iam:PassRole lambda:CreateFunction lambda:InvokeFunction"
	type setup = func(t *testing.T, db *sql.DB, me string)
	bob := func(stmts ...string) setup {
		return func(t *testing.T, db *sql.DB, _ string) {
			user(t, db, "bob", managed(t, db, "bob", policyDoc("", stmts...)))
		}
	}
	strongGroup := func(t *testing.T, db *sql.DB, _ string) { strong(t, db, group(t, db, "admins")) }
	for _, c := range []struct {
		name  string
		mine  []string
		setup setup
		want  map[string]string // field -> the new target; every other field has none
	}{
		{name: "report: a role", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", "*")}, want: map[string]string{"attach_role_policy": r + "new"}},
		{name: "report: a group", mine: []string{can("iam:CreateGroup iam:AttachGroupPolicy iam:AddUserToGroup", "*")}, want: map[string]string{"add_user_to_group": g + "new"}},

		{name: "role: put", mine: []string{can("iam:CreateRole iam:PutRolePolicy", "*")}, want: map[string]string{"put_role_policy": r + "new"}},
		{name: "role: create alone", mine: []string{can("iam:CreateRole", "*")}},
		{name: "role: attach alone", mine: []string{can("iam:AttachRolePolicy", "*")}},
		{name: "role: create, and change the trust policy or assume", mine: []string{can("iam:CreateRole iam:UpdateAssumeRolePolicy sts:AssumeRole", "*")}},
		{name: "role: pass it", mine: []string{can("iam:CreateRole iam:AttachRolePolicy "+lambda, "*")}, want: map[string]string{"attach_role_policy": r + "new", "passrole_createfunction": r + "new"}},
		{name: "role: pass it, without a policy", mine: []string{can("iam:CreateRole "+lambda, "*")}},
		{name: "role: pass it, without the service", mine: []string{can("iam:CreateRole iam:AttachRolePolicy iam:PassRole lambda:CreateFunction", "*")}, want: map[string]string{"attach_role_policy": r + "new"}},
		{name: "role: pass another name", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", r+"app-*"), can("iam:PassRole", r+"other-*"), can("lambda:*", "*")}, want: map[string]string{"attach_role_policy": r + "app-new"}},

		{name: "group: put", mine: []string{can("iam:CreateGroup iam:PutGroupPolicy iam:AddUserToGroup", "*")}, want: map[string]string{"add_user_to_group": g + "new"}},
		{name: "group: without a policy", mine: []string{can("iam:CreateGroup iam:AddUserToGroup", "*")}},
		{name: "group: can't join", mine: []string{can("iam:CreateGroup iam:AttachGroupPolicy", "*")}},

		{name: "user: attach, key", mine: []string{can("iam:CreateUser iam:AttachUserPolicy iam:CreateAccessKey", u+"x-*")}, want: map[string]string{"create_access_key": u + "x-new", "attach_user_policy_access_key": u + "x-new"}},
		{name: "user: put, key", mine: []string{can("iam:CreateUser iam:PutUserPolicy iam:CreateAccessKey", u+"x-*")}, want: map[string]string{"create_access_key": u + "x-new", "put_user_policy_access_key": u + "x-new"}},
		{name: "user: put, password", mine: []string{can("iam:CreateUser iam:PutUserPolicy iam:CreateLoginProfile", u+"x-*")}, want: map[string]string{"create_login_profile": u + "x-new"}},
		{name: "user: has no password to change", mine: []string{can("iam:CreateUser iam:PutUserPolicy iam:UpdateLoginProfile", u+"x-*")}},
		{name: "user: without a policy", mine: []string{can("iam:CreateUser iam:CreateAccessKey", "*")}},
		{name: "user: without a key", mine: []string{can("iam:CreateUser iam:AttachUserPolicy", u+"x-*")}},
		{name: "user: in a strong group", mine: []string{can("iam:CreateUser iam:AddUserToGroup iam:CreateAccessKey", "*")}, setup: strongGroup, want: map[string]string{"create_access_key": u + "new"}},
		{name: "user: in a group that u may do nothing more in", mine: []string{can("iam:CreateUser iam:AddUserToGroup iam:CreateAccessKey", "*")}, setup: func(t *testing.T, db *sql.DB, _ string) { group(t, db, "none") }},
		{name: "user: in a group that u's own Deny makes useless for u", mine: []string{can("iam:CreateUser iam:AddUserToGroup iam:CreateLoginProfile", "*"), cannot("s3:*", "*")}, setup: strongGroup, want: map[string]string{"create_login_profile": u + "new"}},
		{name: "user: in a new group", mine: []string{can("iam:CreateUser iam:CreateGroup iam:PutGroupPolicy iam:AddUserToGroup iam:CreateAccessKey", "*")}, want: map[string]string{"create_access_key": u + "new", "add_user_to_group": g + "new"}},

		{name: "name: the same prefix", mine: []string{can("iam:CreateRole", r+"app-*"), can("iam:AttachRolePolicy", r+"app-*")}, want: map[string]string{"attach_role_policy": r + "app-new"}},
		{name: "name: another prefix", mine: []string{can("iam:CreateRole", r+"app-*"), can("iam:AttachRolePolicy", r+"other-*")}},
		{name: "name: a prefix and an end", mine: []string{can("iam:CreateRole", r+"app-*"), can("iam:AttachRolePolicy", r+"*-admin")}, want: map[string]string{"attach_role_policy": r + "app-admin"}},
		{name: "name: with a path", mine: []string{can("iam:CreateRole", r+"team/*"), can("iam:AttachRolePolicy", r+"team/a/*")}, want: map[string]string{"attach_role_policy": r + "team/a/new"}},
		{name: "name: another path", mine: []string{can("iam:CreateRole", r+"team/*"), can("iam:AttachRolePolicy", r+"app/*")}},
		{name: "name: only one", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", r+"one")}, want: map[string]string{"attach_role_policy": r + "one"}},
		{name: "name: only one, which exists", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", r+"harmless")}},
		{name: "name: only one, which exists in another case and path", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", r+"x/HARMLESS")}},
		{name: "name: question marks", mine: []string{can("iam:CreateRole", r+"??"), can("iam:AttachRolePolicy", r+"*z")}, want: map[string]string{"attach_role_policy": r + "az"}},
		{name: "name: a Deny leaves another one", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", r+"app-*"), cannot("iam:AttachRolePolicy", r+"app-n*")}, want: map[string]string{"attach_role_policy": r + "app-"}},
		{name: "name: a Deny on all", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", "*"), cannot("iam:CreateRole", "*")}},
		{name: "name: a Deny on each that is left", mine: []string{can("iam:CreateRole", r+"app-*"), can("iam:AttachRolePolicy", "*"), cannot("iam:AttachRolePolicy", r+"app*")}},
		{name: "name: the path of AWS", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", r+"aws-service-role/*")}},
		{name: "name: NotResource", mine: []string{`{"Effect":"Allow","Action":"iam:*Role*","NotResource":"` + r + `new"}`, cannot("iam:UpdateAssumeRolePolicy", "*")}, want: map[string]string{"attach_role_policy": r + "anew", "put_role_policy": r + "anew"}},

		{name: "condition: a boundary", mine: []string{onlyIf("iam:CreateRole iam:AttachRolePolicy", "*", `{"StringEquals":{"iam:PermissionsBoundary":"`+acct+`policy/b"}}`)}, want: map[string]string{"attach_role_policy": r + "new"}},
		{name: "condition: which policy, on the attach", mine: []string{can("iam:CreateRole", "*"), onlyIf("iam:AttachRolePolicy", "*", `{"ArnEquals":{"iam:PolicyARN":"`+acct+`policy/b"}}`)}, want: map[string]string{"attach_role_policy": r + "new"}},
		{name: "condition: one that iam:CreateRole never has", mine: []string{onlyIf("iam:CreateRole iam:AttachRolePolicy", "*", `{"ArnEquals":{"iam:PolicyARN":"`+acct+`policy/b"}}`)}},
		{name: "condition: one that iam:CreateGroup never has", mine: []string{onlyIf("iam:CreateGroup iam:AttachGroupPolicy iam:AddUserToGroup", "*", `{"StringEquals":{"iam:PermissionsBoundary":"`+acct+`policy/b"}}`)}},
		{name: "condition: if it is there", mine: []string{onlyIf("iam:CreateRole iam:AttachRolePolicy", "*", `{"ArnEqualsIfExists":{"iam:PolicyARN":"`+acct+`policy/b"}}`)}, want: map[string]string{"attach_role_policy": r + "new"}},
		{name: "condition: a Deny of all but one policy", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", "*"), strings.Replace(onlyIf("iam:CreateRole", "*", `{"ArnNotEquals":{"iam:PolicyARN":"`+acct+`policy/b"}}`), "Allow", "Deny", 1)}},
		{name: "condition: it is there", mine: []string{onlyIf("iam:CreateRole iam:AttachRolePolicy", "*", `{"Null":{"iam:PolicyARN":"false"}}`)}},
		{name: "condition: it isn't there", mine: []string{onlyIf("iam:CreateRole iam:AttachRolePolicy", "*", `{"Null":{"iam:PolicyARN":"true"}}`)}, want: map[string]string{"attach_role_policy": r + "new"}},

		{name: "through a user", mine: []string{can("iam:AttachRolePolicy", "*"), can("iam:CreateAccessKey", u+"bob")}, setup: bob(can("iam:CreateRole", "*")), want: map[string]string{"attach_role_policy": r + "new"}},
		{name: "through a user, on another name", mine: []string{can("iam:AttachRolePolicy", r+"a*"), can("iam:CreateAccessKey", u+"bob")}, setup: bob(can("iam:CreateRole", r+"b*"))},
		{name: "through a user that u can't take over", mine: []string{can("iam:AttachRolePolicy", "*")}, setup: bob(can("iam:CreateRole", "*"))},
		{name: "through a role", mine: []string{can("iam:AttachRolePolicy", r+"app-*")}, setup: func(t *testing.T, db *sql.DB, me string) {
			mid := role(t, db, "mid", managed(t, db, "mid", allow("iam:CreateRole", "*")))
			exec(t, db, `UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, trustAWS(me), mid)
		}, want: map[string]string{"attach_role_policy": r + "app-new"}},
		{name: "through a new user in a group", mine: []string{can("iam:AttachRolePolicy", r+"app-*"), can("iam:CreateUser iam:AddUserToGroup iam:CreateAccessKey", "*"), cannot("iam:CreateRole", "*")}, setup: func(t *testing.T, db *sql.DB, _ string) {
			group(t, db, "makers", managed(t, db, "makers", allow("iam:CreateRole", "*")))
		}, want: map[string]string{"attach_role_policy": r + "app-new", "create_access_key": u + "new"}},
		{name: "after u removes its Deny", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", "*"), can("iam:DeleteUserPolicy", u+"me")}, setup: func(t *testing.T, db *sql.DB, me string) {
			inline(t, db, "iam_user", me, policyDoc("", cannot("iam:CreateRole", "*")))
		}, want: map[string]string{"attach_role_policy": r + "new"}},
		{name: "u's boundary", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", "*")}, setup: func(t *testing.T, db *sql.DB, me string) {
			setBoundary(t, db, "iam_user", me, managed(t, db, "b", allow("iam:Create*", "*")))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			me := user(t, db, "me", managed(t, db, "p", policyDoc("", c.mine...)))
			serviceRole(t, db, "harmless", trustAWS(acct+"user/gone"))
			if c.setup != nil {
				c.setup(t, db, me)
			}
			s := run(t, db)
			paths, _ := Paths()
			for _, field := range Fields(paths) {
				var want []string
				if c.want[field] != "" {
					want = []string{c.want[field]}
				}
				if got := newTargets(s, me, field); !slices.Equal(got, want) {
					t.Errorf("%s: new targets %q, want %q", field, got, want)
				}
			}
		})
	}
}

// Every path that passes a role has the new one, for its own service.
func TestCreatedRoleForEveryService(t *testing.T) {
	paths, _ := Paths()
	n := 0
	for _, path := range paths {
		if path.Target != "service_role" {
			continue
		}
		n++
		db := newDB(t)
		u := user(t, db, "u", managed(t, db, "p", policyDoc("", can(strings.Join(path.Actions, " "), "*"), can("iam:CreateRole iam:PutRolePolicy", acct+"role/x-*"))))
		role(t, db, "harmless")
		if got := newTargets(run(t, db), u, path.Field); !slices.Equal(got, []string{acct + "role/x-new"}) {
			t.Errorf("%s: new targets %q", path.PathfindingID, got)
		}
	}
	if n < 10 {
		t.Errorf("only %d paths pass a role", n)
	}
}

// The evidence names the new target, says that it doesn't exist and how it is
// made, and keeps each undecided condition with its action.
func TestEvidenceOfCreatedTarget(t *testing.T) {
	const x = acct + "role/x-new"
	db := newDB(t)
	boundary := `{"StringEquals":{"iam:PermissionsBoundary":"` + acct + `policy/b"}}`
	which := `{"ArnEquals":{"iam:PolicyARN":"` + acct + `policy/b"}}`
	u := user(t, db, "u", managed(t, db, "p", policyDoc("",
		onlyIf("iam:CreateRole", acct+"role/x-*", boundary), onlyIf("iam:AttachRolePolicy", "*", which), can("iam:PassRole lambda:CreateFunction lambda:InvokeFunction", "*"))))
	mine := strong(t, db, serviceRole(t, db, "mine", trusts(`"lambda.amazonaws.com"`)))
	s := run(t, db)
	const latent = "can reach a new role, such as " + x + ", which doesn't exist yet"
	const create, attach = "iam:CreateRole StringEquals:iam:PermissionsBoundary", "iam:AttachRolePolicy ArnEquals:iam:PolicyARN"
	got := s.Evidence(u, "passrole_createfunction") // the role that exists and the new one share a grant
	if len(got) != 3 || got[0].Latent != latent || got[0].Action != "iam:PassRole" || !slices.Equal(got[0].Targets, []string{mine}) || !slices.Equal(got[0].UndecidedConditions, []string{attach, create}) ||
		got[1].Latent != "" || got[2].Latent != "" {
		t.Errorf("passrole_createfunction: %+v", got)
	}
	delta := deltaOf(t, s, u, "passrole_createfunction")
	for _, line := range []string{
		"the principal can iam:CreateRole on " + x + ", which makes a role that trusts whom the principal wants (undecided: StringEquals:iam:PermissionsBoundary)",
		"the principal can iam:AttachRolePolicy on " + x,
	} {
		if !slices.Contains(delta, line) {
			t.Errorf("permission_delta lacks %q: %q", line, delta)
		}
	}
	f := escalation(t, s, u)["attach_role_policy"]
	if f["has_policy_arn_condition"] != true {
		t.Errorf("attach_role_policy = %v", f)
	}
}

// Who makes it, if that isn't the principal, is in permission_delta.
func TestEvidenceOfWhoCreates(t *testing.T) {
	db := newDB(t)
	me := user(t, db, "me", managed(t, db, "p", policyDoc("", can("iam:AttachRolePolicy", "*"), can("iam:CreateAccessKey", "*"))))
	bob := user(t, db, "bob", managed(t, db, "bob", allow("iam:CreateRole", "*")))
	serviceRole(t, db, "harmless", trustAWS(acct+"user/gone"))
	want := "the principal can act as " + bob + ", which can iam:CreateRole on " + acct + "role/new, which makes a role that trusts whom the principal wants"
	if got := deltaOf(t, run(t, db), me, "attach_role_policy"); !slices.Equal(got, []string{want}) {
		t.Errorf("permission_delta %q, want %q", got, want)
	}
}

// Without any role in the account, the new role is named once, and not also as
// "none exists".
func TestCreatedTargetReplacesTheLatentForm(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u", managed(t, db, "p", policyDoc("", can("iam:CreateRole iam:AttachRolePolicy", "*"))))
	if g := run(t, db).Evidence(u, "attach_role_policy"); len(g) != 1 || !strings.Contains(g[0].Latent, "doesn't exist yet") {
		t.Errorf("%+v", g)
	}
}

// Where the patterns are too many to tell if one name fits them all, the path
// counts as open. Where it takes a while but can be told, it is told.
func TestNameTooHardToTell(t *testing.T) {
	const r = acct + "role/"
	var hard, easy []string
	for i := range 14 {
		c := string(rune('a' + i))
		hard = append(hard, r+"*"+c+"*"+c+"*") // which of them have come once: 2^14 beginnings
		easy = append(easy, r+"*word"+c+"*")
	}
	deny := func(patterns []string) string {
		return `{"Effect":"Deny","Action":"iam:AttachRolePolicy","Resource":["` + strings.Join(patterns, `","`) + `"]}`
	}
	for _, c := range []struct {
		name string
		mine []string
		want []string
	}{
		{"hard, and none fits", []string{can("iam:CreateRole iam:AttachRolePolicy", "*"), deny(append(hard, r+"*"))}, []string{r + "*"}},
		{"easy, and none fits", []string{can("iam:CreateRole", r+"app-*"), can("iam:AttachRolePolicy", r+"other-*"), deny(easy)}, nil},
		{"easy", []string{can("iam:CreateRole iam:AttachRolePolicy", "*"), deny(easy)}, []string{r + "new"}},
	} {
		db := newDB(t)
		u := user(t, db, "u", managed(t, db, "p", policyDoc("", c.mine...)))
		if got := newTargets(run(t, db), u, "attach_role_policy"); !slices.Equal(got, c.want) {
			t.Errorf("%s: new targets %q, want %q", c.name, got, c.want)
		}
	}
}

// A user that exists gives more too if the principal can put it in a group that
// does, also where the principal's own Deny keeps it from joining that group itself.
func TestUserPutInAGroup(t *testing.T) {
	const bob = acct + "user/bob"
	for _, c := range []struct {
		name  string
		mine  []string
		his   string // bob's policy
		group string // the policy of the group team
		in    bool   // bob is in it
		want  string // a line of permission_delta; "": closed
	}{
		{name: "a strong group", mine: []string{can("iam:AddUserToGroup iam:CreateAccessKey", "*"), cannot("s3:*", "*")}, group: allow("s3:*", "*"),
			want: "the principal can iam:AddUserToGroup on " + acct + "group/team, which gives " + bob + " more access"},
		{name: "a group that gives nothing more", mine: []string{can("iam:AddUserToGroup iam:CreateAccessKey s3:GetObject", "*")}, group: readObjects},
		{name: "without the permission", mine: []string{can("iam:CreateAccessKey", "*")}, group: allow("s3:*", "*")},
		{name: "on another group", mine: []string{can("iam:CreateAccessKey", "*"), can("iam:AddUserToGroup", acct+"group/other")}, group: allow("s3:*", "*")},
		{name: "his own Deny", mine: []string{can("iam:AddUserToGroup iam:CreateAccessKey", "*")}, his: denyAll, group: allow("s3:*", "*")},
		{name: "his own Deny, that the principal can remove", mine: []string{can("iam:AddUserToGroup iam:CreateAccessKey iam:DetachUserPolicy", "*")}, his: denyAll, group: allow("s3:*", "*"),
			want: "the principal can iam:DetachUserPolicy on " + bob + ", which removes its Deny"},
		{name: "a member already", mine: []string{can("iam:AddUserToGroup iam:CreateAccessKey s3:*", "*")}, group: allow("s3:*", "*"), in: true},
		{name: "a group that the principal can raise", mine: []string{can("iam:AddUserToGroup iam:CreateAccessKey iam:PutGroupPolicy", "*")}, group: `{"Statement":[]}`,
			want: "the principal can iam:PutGroupPolicy on " + acct + "group/team"},
		{name: "a new group", mine: []string{can("iam:AddUserToGroup iam:CreateAccessKey iam:PutGroupPolicy iam:CreateGroup", acct+"group/x"), can("iam:CreateAccessKey", "*")}, group: `{"Statement":[]}`,
			want: "the principal can iam:CreateGroup on " + acct + "group/x, which makes a group without policies"},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			me := user(t, db, "me", managed(t, db, "p", policyDoc("", c.mine...)))
			his := c.his
			if his == "" {
				his = `{"Statement":[]}`
			}
			user(t, db, "bob", managed(t, db, "his", his))
			g := group(t, db, "team", managed(t, db, "team", c.group))
			if c.in {
				member(t, db, bob, g)
			}
			s := run(t, db)
			got := deltaOf(t, s, me, "create_access_key")
			if (s.Evidence(me, "create_access_key") != nil) != (c.want != "") || c.want != "" && !slices.Contains(got, c.want) {
				t.Errorf("permission_delta %q, want %q", got, c.want)
			}
		})
	}
}

// Deleting a role and creating it again writes its trust policy anew. That matters
// where the principal may do so only on names that exist.
func TestRoleMadeAnew(t *testing.T) {
	const his = acct + "role/his"
	const both = "iam:CreateRole iam:DeleteRole iam:AttachRolePolicy"
	attached := func(t *testing.T, db *sql.DB) {
		exec(t, db, `UPDATE iam_role SET attached_policy_arns = json_array(?) WHERE arn = ?`, managed(t, db, "his", readObjects), his)
	}
	inlined := func(t *testing.T, db *sql.DB) { inline(t, db, "iam_role", his, readObjects) }
	for _, c := range []struct {
		name  string
		mine  []string
		setup func(t *testing.T, db *sql.DB)
		open  bool
	}{
		{name: "delete, create, attach", mine: []string{can(both, his)}, open: true},
		{name: "without the delete", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", his)}},
		{name: "without a policy for it", mine: []string{can("iam:CreateRole iam:DeleteRole", his)}},
		{name: "delete another one", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", his), can("iam:DeleteRole", acct+"role/x")}},
		{name: "it has a policy", mine: []string{can(both, his)}, setup: attached},
		{name: "it has a policy, which the principal can detach", mine: []string{can(both+" iam:DetachRolePolicy", his)}, setup: attached, open: true},
		{name: "it has an inline policy", mine: []string{can(both+" iam:DetachRolePolicy", his)}, setup: inlined},
		{name: "it has an inline policy, which the principal can delete", mine: []string{can(both+" iam:DeleteRolePolicy", his)}, setup: inlined, open: true},
		{name: "in another path", mine: []string{can("iam:CreateRole iam:AttachRolePolicy", acct+"role/x/his"), can("iam:DeleteRole", his)}, open: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			me := user(t, db, "me", managed(t, db, "p", policyDoc("", c.mine...)))
			serviceRole(t, db, "his", trustAWS(acct+"user/gone"))
			if c.setup != nil {
				c.setup(t, db)
			}
			s := run(t, db)
			got := newTargets(s, me, "attach_role_policy")
			if (len(got) == 1) != c.open {
				t.Fatalf("new targets %q, want open %v", got, c.open)
			}
			line := "the principal can iam:DeleteRole on " + his + ", which lets it make that role anew"
			if delta := deltaOf(t, s, me, "attach_role_policy"); c.open && !slices.Contains(delta, line) {
				t.Errorf("permission_delta %q, want %q", delta, line)
			}
		})
	}
}

// A role can't delete itself and go on.
func TestRoleMakesItselfAnew(t *testing.T) {
	db := newDB(t)
	r := role(t, db, "r", managed(t, db, "p", policyDoc("", can("iam:CreateRole iam:DeleteRole iam:DetachRolePolicy", acct+"role/r"))))
	role(t, db, "other")
	if got := run(t, db).Fields(r); got != nil {
		t.Errorf("open: %q", got)
	}
}

// Who can already act as a role can make it anew as an admin too, and an admin can use
// each role. Release 15 forgot that, so put_role_policy was missing here; its
// other open paths were there.
func TestRoleMadeAnewByWhoCanAssumeIt(t *testing.T) {
	const r, u = acct + "role/", acct + "user/"
	const anew = "iam:DeleteRole iam:DeleteRolePolicy iam:CreateRole iam:AttachRolePolicy"
	for name, c := range map[string]struct {
		mine, bob []string
		who       string // whom role x trusts
	}{
		"itself":         {[]string{can(anew, r+"x"), can("iam:PutRolePolicy", r+"t")}, nil, "u"},
		"another person": {[]string{can("iam:CreateAccessKey", u+"bob"), can("iam:PutRolePolicy", r+"t")}, []string{can(anew, r+"x")}, "bob"},
	} {
		t.Run(name, func(t *testing.T) {
			db := newDB(t)
			inline := func(kind, arn string, stmts ...string) {
				exec(t, db, `UPDATE iam_`+kind+` SET inline_policies = json_array(json_object('PolicyName', 'p', 'PolicyDocument', ?)) WHERE arn = ?`, policyDoc("", stmts...), arn)
			}
			me := user(t, db, "u")
			inline("user", me, c.mine...)
			if bob := user(t, db, "bob"); c.bob != nil {
				inline("user", bob, c.bob...)
			}
			x, last := serviceRole(t, db, "x", trustAWS(u+c.who)), serviceRole(t, db, "t", trustAWS(u+"gone"))
			for _, arn := range []string{x, last} {
				inline("role", arn, can("logs:PutLogEvents", "*"))
			}
			setBoundary(t, db, "iam_role", x, managed(t, db, "limit", policyDoc("", can("logs:PutLogEvents", "*")))) // the x that is there can't become an admin
			if got := targets(t, run(t, db), me, "put_role_policy"); !slices.Equal(got, []string{last}) {
				t.Errorf("put_role_policy: %q", got)
			}
		})
	}
}

// It records what we report today, which is too much. Role r can switch its own
// policy to a version that allows s3:PutObject. A group allows that too, so a user
// that r puts there gets nothing that r can't have by itself. But a role is
// compared with what it has as captured, not with what it has by then, as a
// user who joins is. The brute force does that too, and says that the path is
// closed: seed 964 of rand.NewPCG(seed, 8), about 1 in 8,000 accounts.
func TestRoleAddsToGroupWithWhatItCanGiveItself(t *testing.T) {
	db := newDB(t)
	own := managed(t, db, "own", policyDoc("", can("s3:GetObject", "*"), cannot("iam:AddUserToGroup", "*")))
	addVersion(t, db, own, "v1", true, policyDoc("", can("s3:GetObject", "*"), cannot("iam:AddUserToGroup", "*")))
	addVersion(t, db, own, "v2", false, policyDoc("", can("s3:GetObject s3:PutObject", "*")))
	r := role(t, db, "r", own, managed(t, db, "change", policyDoc("", can("iam:AddUserToGroup iam:SetDefaultPolicyVersion", "*"))))
	g := group(t, db, "g", managed(t, db, "put", policyDoc("", can("s3:PutObject", "*"))))
	if got := targets(t, run(t, db), r, "add_user_to_group"); !slices.Equal(got, []string{g}) {
		t.Errorf("add_user_to_group: %q", got)
	}
}

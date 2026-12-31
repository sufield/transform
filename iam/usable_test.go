package iam

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
)

const attachHis = `{"Effect":"Allow","Action":["iam:AttachRolePolicy","iam:PutRolePolicy"],"Resource":"` + acct + `role/his"}`

// A policy on a role gives the principal something only if it can come to act as
// that role.
func TestChangedRoleMustBeUsable(t *testing.T) {
	const bob, his, mid, u = acct + "user/bob", acct + "role/his", acct + "role/mid", acct + "user/u"
	nobody := trustAWS(acct + "user/nobody")
	stmt := func(action, resource string) string {
		return `{"Effect":"Allow","Action":["` + strings.ReplaceAll(action, " ", `","`) + `"],"Resource":"` + resource + `"}`
	}
	deny := func(action string) string { return `{"Effect":"Deny","Action":"` + action + `","Resource":"*"}` }
	type setup = func(t *testing.T, db *sql.DB)
	none := func(*testing.T, *sql.DB) {}
	withBob := func(stmts ...string) setup {
		return func(t *testing.T, db *sql.DB) { user(t, db, "bob", managed(t, db, "bob", policyDoc("", stmts...))) }
	}
	withRole := func(trust string, stmts ...string) setup {
		return func(t *testing.T, db *sql.DB) {
			r := role(t, db, "mid", managed(t, db, "mid", policyDoc("", stmts...)))
			exec(t, db, `UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, trust, r)
		}
	}
	both := func(all ...setup) setup {
		return func(t *testing.T, db *sql.DB) {
			for _, s := range all {
				s(t, db)
			}
		}
	}
	notPrincipal := `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","NotPrincipal":{"AWS":"` + bob + `"}}]}`
	federated := `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRoleWithSAML","Principal":{"Federated":"` + acct + `saml-provider/x"}}]}`
	for _, c := range []struct {
		name  string
		trust string   // of the role
		mine  []string // u's other statements
		setup setup
		open  bool
	}{
		{name: "nothing lets it use the role", trust: nobody},
		{name: "a trust policy without statements", trust: `{"Statement":[]}`},
		{name: "a federated trust", trust: federated},

		{name: "assume: the trust names it", trust: trustAWS(u), open: true},
		{name: "assume: the trust names it, but its Deny", trust: trustAWS(u), mine: []string{deny("sts:*")}},
		{name: "assume: through the account", trust: trustAWS(acct + "root"), mine: []string{stmt("sts:AssumeRole", his)}, open: true},
		{name: "assume: through the account, without the permission", trust: trustAWS(acct + "root")},
		{name: "assume: undecided", trust: `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + u + `"},"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]}`, open: true},
		{name: "assume: a NotPrincipal", trust: notPrincipal, open: true},

		{name: "trust policy: may change it", trust: nobody, mine: []string{stmt("iam:UpdateAssumeRolePolicy", his)}, open: true},
		{name: "trust policy: of another role", trust: nobody, mine: []string{stmt("iam:UpdateAssumeRolePolicy", mid)}, setup: withRole(nobody)},

		{name: "service: pass it", trust: trusts(`"lambda.amazonaws.com"`), mine: []string{stmt("iam:PassRole lambda:CreateFunction lambda:InvokeFunction", "*")}, open: true},
		{name: "service: pass it, to one that it doesn't trust", trust: trusts(`"ec2.amazonaws.com"`), mine: []string{stmt("iam:PassRole lambda:CreateFunction lambda:InvokeFunction", "*")}},
		{name: "service: may not pass it", trust: trusts(`"lambda.amazonaws.com"`), mine: []string{stmt("lambda:CreateFunction lambda:InvokeFunction", "*")}},
		{name: "service: change a function", trust: trusts(`"lambda.amazonaws.com"`), mine: []string{stmt("lambda:UpdateFunctionCode", "*")}, open: true},
		{name: "service: change a function, the role is of another service", trust: trusts(`"glue.amazonaws.com"`), mine: []string{stmt("lambda:UpdateFunctionCode", "*")}},
		{name: "service: a command on an instance", trust: trusts(`"ec2.amazonaws.com"`), mine: []string{stmt("ssm:SendCommand", "*")}, open: true},
		{name: "service: no path knows it", trust: trusts(`"ecs-tasks.amazonaws.com"`), mine: []string{stmt("iam:PassRole", "*")}, open: true},
		{name: "service: no path knows it, and it may not pass the role", trust: trusts(`"ecs-tasks.amazonaws.com"`)},

		{name: "user: its key", trust: trustAWS(bob), mine: []string{stmt("iam:CreateAccessKey", bob)}, setup: withBob(), open: true},
		{name: "user: its console password", trust: trustAWS(bob), mine: []string{stmt("iam:UpdateLoginProfile", bob)}, setup: withBob(), open: true},
		{name: "user: not that one", trust: trustAWS(bob), mine: []string{stmt("iam:CreateAccessKey", acct+"user/carol")}, setup: withBob()},
		{name: "user: its Deny", trust: trustAWS(bob), mine: []string{stmt("iam:CreateAccessKey", bob)}, setup: withBob(deny("sts:AssumeRole"))},
		{name: "user: its Deny, that u can remove", trust: trustAWS(bob), mine: []string{stmt("iam:CreateAccessKey iam:DetachUserPolicy", bob)}, setup: withBob(deny("sts:AssumeRole")), open: true},
		{name: "user: its Deny, that it can remove", trust: trustAWS(bob), mine: []string{stmt("iam:CreateAccessKey", bob)}, setup: withBob(deny("sts:AssumeRole"), stmt("iam:DetachUserPolicy", bob)), open: true},
		{name: "user: its Deny goes, with the Allow", trust: trustAWS(acct + "root"), mine: []string{stmt("iam:CreateAccessKey iam:DetachUserPolicy", bob)}, setup: withBob(deny("sts:AssumeRole"), stmt("sts:AssumeRole", "*"))},
		{name: "user: u gives it the permission", trust: nobody, mine: []string{stmt("iam:CreateAccessKey iam:PutUserPolicy", bob)}, setup: withBob(), open: true},
		{name: "user: changes the trust policy", trust: nobody, mine: []string{stmt("iam:CreateAccessKey", bob)}, setup: withBob(stmt("iam:UpdateAssumeRolePolicy", his)), open: true},

		{name: "role: assumes it", trust: trustAWS(mid), setup: withRole(trustAWS(u)), open: true},
		{name: "role: assumes it, as a session", trust: trustAWS("arn:aws:sts::000000000000:assumed-role/mid/work"), setup: withRole(trustAWS(u)), open: true},
		{name: "role: that u can't use", trust: trustAWS(mid), setup: withRole(nobody)},
		{name: "role: passed to a service", trust: trustAWS(mid), mine: []string{stmt("iam:PassRole ec2:RunInstances", "*")}, setup: withRole(trusts(`"ec2.amazonaws.com"`)), open: true},
		{name: "role: through a user", trust: trustAWS(mid), mine: []string{stmt("iam:CreateAccessKey", bob)}, setup: both(withBob(), withRole(trustAWS(bob))), open: true},

		{name: "group: lets it assume the role", trust: trustAWS(acct + "root"), mine: []string{stmt("iam:AddUserToGroup", "*")}, setup: func(t *testing.T, db *sql.DB) {
			group(t, db, "g", managed(t, db, "g", allow("sts:AssumeRole", "*")))
		}, open: true},
		{name: "group: harmless", trust: trustAWS(acct + "root"), mine: []string{stmt("iam:AddUserToGroup", "*")}, setup: func(t *testing.T, db *sql.DB) { group(t, db, "g", managed(t, db, "g", readObjects)) }},
		{name: "group: u gives it the permission after it joined", trust: trustAWS(acct + "root"), mine: []string{stmt("iam:AddUserToGroup iam:PutGroupPolicy", "*")}, setup: func(t *testing.T, db *sql.DB) { group(t, db, "g") }, open: true},
		{name: "two groups together", trust: trusts(`"lambda.amazonaws.com"`), mine: []string{stmt("iam:AddUserToGroup", "*")}, setup: func(t *testing.T, db *sql.DB) {
			group(t, db, "g1", managed(t, db, "g1", statement1("lambda:CreateFunction", "lambda:InvokeFunction")))
			group(t, db, "g2", managed(t, db, "g2", allow("iam:PassRole", "*")))
		}, open: true},
		{name: "itself: it can give itself the permission", trust: trustAWS(acct + "root"), mine: []string{stmt("iam:AttachUserPolicy", u)}, open: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			user(t, db, "u", managed(t, db, "p", policyDoc("", append([]string{attachHis}, c.mine...)...)))
			exec(t, db, `INSERT INTO iam_role (arn, name, assume_role_policy) VALUES (?, 'his', ?)`, his, c.trust)
			if c.setup == nil {
				c.setup = none
			}
			c.setup(t, db)
			s := run(t, db)
			for _, field := range []string{"attach_role_policy", "put_role_policy"} {
				if g := s.Evidence(u, field); (g != nil) != c.open {
					t.Errorf("%s: %+v, want open %v", field, g, c.open)
				}
			}
		})
	}
}

// A role that may change itself is found, one that may change another role isn't.
func TestRoleThatChangesItself(t *testing.T) {
	for on, open := range map[string]bool{"r": true, "other": false} {
		db := newDB(t)
		role(t, db, "other")
		r := role(t, db, "r", managed(t, db, "p", allow("iam:AttachRolePolicy", acct+"role/"+on)))
		if g := run(t, db).Evidence(r, "attach_role_policy"); (g != nil) != open {
			t.Errorf("on %s: %+v, want open %v", on, g, open)
		}
	}
}

// Only the statements that reach a usable role count, also for the NOCONDITION
// control.
func TestUsableRoleDecidesTheCondition(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u", managed(t, db, "p", policyDoc("",
		`{"Effect":"Allow","Action":"iam:AttachRolePolicy","Resource":"`+acct+`role/his"}`,
		`{"Effect":"Allow","Action":"iam:AttachRolePolicy","Resource":"`+acct+`role/mine","Condition":{"ArnEquals":{"iam:PolicyARN":"`+acct+`policy/safe"}}}`)))
	serviceRole(t, db, "his", trustAWS(acct+"user/nobody"))
	mine := serviceRole(t, db, "mine", trustAWS(u))
	setBoundary(t, db, "iam_role", mine, managed(t, db, "b", allow("s3:*", "*"))) // else it could let u into the other one
	s := run(t, db)
	if got := targets(t, s, u, "attach_role_policy"); !slices.Equal(got, []string{mine}) {
		t.Errorf("targets %q, want %s", got, mine)
	}
	if f := escalation(t, s, u)["attach_role_policy"]; f["has_policy_arn_condition"] != true || f["permission_delta"] != nil {
		t.Errorf("attach_role_policy = %v", f)
	}
}

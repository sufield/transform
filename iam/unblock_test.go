package iam

import (
	"database/sql"
	"fmt"
	"slices"
	"testing"
)

const denyAll = `{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`

// inline gives a user, role or group one inline policy.
func inline(t *testing.T, db *sql.DB, table, arn, doc string) {
	t.Helper()
	exec(t, db, `UPDATE `+table+` SET inline_policies = json_array(json_object('PolicyName', 'inline', 'PolicyDocument', ?)) WHERE arn = ?`, doc, arn)
}

// The principal may remove what blocks bob, then create a key for bob.
func TestBlockThatThePrincipalCanRemove(t *testing.T) {
	const bob, team, pol, strongRole = acct + "user/bob", acct + "group/team", acct + "policy/", acct + "role/strong"
	all, get := allow("*", "*"), allow("s3:GetObject", "*")
	denyGet := `{"Statement":[{"Effect":"Deny","Action":"s3:GetObject","Resource":"*"}]}`
	both := policyDoc("", `{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}`, `{"Effect":"Deny","Action":"*","Resource":"*"}`)
	type setup = func(t *testing.T, db *sql.DB, u, bob string)
	inlineDeny := func(t *testing.T, db *sql.DB, _, bob string) { inline(t, db, "iam_user", bob, denyAll) }
	inTeam := func(attached, inlined string) setup {
		return func(t *testing.T, db *sql.DB, _, bob string) {
			var arns []string
			if attached != "" {
				arns = []string{managed(t, db, "team0", attached)}
			}
			g := group(t, db, "team", arns...)
			if inlined != "" {
				inline(t, db, "iam_group", g, inlined)
			}
			member(t, db, bob, g)
		}
	}
	bound := func(d string, versions ...string) setup {
		return func(t *testing.T, db *sql.DB, _, bob string) {
			setBoundary(t, db, "iam_user", bob, managed(t, db, "b", d))
			for i, v := range versions {
				addVersion(t, db, pol+"b", fmt.Sprint("v", i), i == 0, v)
			}
		}
	}
	versions := func(name string, docs ...string) setup { // the first is the default
		return func(t *testing.T, db *sql.DB, _, _ string) {
			for i, v := range docs {
				addVersion(t, db, pol+name, fmt.Sprint("v", i), i == 0, v)
			}
		}
	}
	// weak is a role that bob can assume, allowed get and denied everything.
	weak := func(trusted string, attached ...string) setup {
		return func(t *testing.T, db *sql.DB, _, _ string) {
			var arns []string
			for i, d := range attached {
				arns = append(arns, managed(t, db, fmt.Sprint("weak", i), d))
			}
			r := role(t, db, "weak", arns...)
			exec(t, db, `UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, trustAWS(trusted), r)
		}
	}
	line := func(action, resource, does string) string {
		return "the principal can iam:" + action + " on " + resource + ", which " + does
	}
	const itsDeny, itsBoundary = "removes its Deny", "removes its permissions boundary"
	const bobsDeny, bobsBoundary = "removes a Deny of " + bob, "changes the permissions boundary of " + bob
	for _, c := range []struct {
		name  string
		mine  []string
		his   []string
		setup setup
		want  []string // permission_delta; nil: closed
	}{
		{name: "the example", mine: []string{allow("iam:DetachUserPolicy", bob)}, his: []string{all, denyAll}, want: []string{line("DetachUserPolicy", bob, itsDeny)}},
		{name: "without the permission", his: []string{all, denyAll}},
		{name: "on another user", mine: []string{allow("iam:DetachUserPolicy", acct+"user/carol")}, his: []string{all, denyAll}},
		{name: "on the policy, which isn't what it applies to", mine: []string{allow("iam:DetachUserPolicy", pol+"*")}, his: []string{all, denyAll}},
		{name: "a Deny of the principal blocks it", mine: []string{allow("iam:DetachUserPolicy", "*"), `{"Statement":[{"Effect":"Deny","Action":"iam:Detach*","Resource":"*"}]}`}, his: []string{get, denyAll}},
		{name: "a harmless target", mine: []string{allow("iam:DetachUserPolicy", bob)}, his: []string{denyAll}},
		{name: "it hides only what the principal has", mine: []string{allow("iam:DetachUserPolicy", bob), get}, his: []string{get, denyAll}},
		{name: "the Allow goes with the Deny", mine: []string{allow("iam:DetachUserPolicy", bob)}, his: []string{both}},
		{name: "two Denies, both removable", mine: []string{allow("iam:DetachUserPolicy", bob), allow("iam:DeleteUserPolicy", bob)}, his: []string{get, denyGet}, setup: inlineDeny,
			want: []string{line("DeleteUserPolicy", bob, itsDeny), line("DetachUserPolicy", bob, itsDeny)}},
		{name: "two Denies, one removable", mine: []string{allow("iam:DetachUserPolicy", bob)}, his: []string{get, denyGet}, setup: inlineDeny},
		{name: "two policies with an Allow and a Deny", mine: []string{allow("iam:DetachUserPolicy", bob)}, his: []string{both, policyDoc("", `{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}`, `{"Effect":"Deny","Action":"s3:GetObject","Resource":"*"}`)},
			want: []string{line("DetachUserPolicy", bob, itsDeny)}},
		{name: "a Deny that hides nothing isn't named", mine: []string{allow("iam:DetachUserPolicy", bob), allow("iam:DeleteUserPolicy", bob)}, his: []string{get, denyGet},
			setup: func(t *testing.T, db *sql.DB, _, bob string) {
				inline(t, db, "iam_user", bob, `{"Statement":[{"Effect":"Deny","Action":"sqs:*","Resource":"*"}]}`)
			}, want: []string{line("DetachUserPolicy", bob, itsDeny)}},

		{name: "inline: delete", mine: []string{allow("iam:DeleteUserPolicy", bob)}, his: []string{all}, setup: inlineDeny, want: []string{line("DeleteUserPolicy", bob, itsDeny)}},
		{name: "inline: put", mine: []string{allow("iam:PutUserPolicy", bob)}, his: []string{all}, setup: inlineDeny, want: []string{"the principal can iam:PutUserPolicy on " + bob}},
		{name: "inline: detach doesn't", mine: []string{allow("iam:DetachUserPolicy", bob)}, his: []string{all}, setup: inlineDeny},
		{name: "attached: delete doesn't", mine: []string{allow("iam:DeleteUserPolicy", bob)}, his: []string{all, denyAll}},

		{name: "boundary: delete", mine: []string{allow("iam:DeleteUserPermissionsBoundary", bob)}, his: []string{get}, setup: bound(allow("iam:*", "*")), want: []string{line("DeleteUserPermissionsBoundary", bob, itsBoundary)}},
		{name: "boundary: put", mine: []string{allow("iam:PutUserPermissionsBoundary", bob)}, his: []string{get}, setup: bound(allow("iam:*", "*")), want: []string{line("PutUserPermissionsBoundary", bob, "replaces its permissions boundary")}},
		{name: "boundary: its Deny", mine: []string{allow("iam:DeleteUserPermissionsBoundary", bob)}, his: []string{get}, setup: bound(policyDoc("", `{"Effect":"Allow","Action":"*","Resource":"*"}`, `{"Effect":"Deny","Action":"s3:*","Resource":"*"}`)), want: []string{line("DeleteUserPermissionsBoundary", bob, itsBoundary)}},
		{name: "boundary: harmless", mine: []string{allow("iam:DeleteUserPermissionsBoundary", bob)}, setup: bound(allow("iam:*", "*"))},
		{name: "boundary: hides what the principal has", mine: []string{allow("iam:DeleteUserPermissionsBoundary", bob), get}, his: []string{get}, setup: bound(allow("iam:*", "*"))},
		{name: "boundary: a Deny stays", mine: []string{allow("iam:DeleteUserPermissionsBoundary", bob)}, his: []string{get, denyAll}, setup: bound(allow("iam:*", "*"))},
		{name: "boundary: create a version", mine: []string{allow("iam:CreatePolicyVersion", pol+"b")}, his: []string{get}, setup: bound(allow("iam:*", "*")), want: []string{line("CreatePolicyVersion", pol+"b", bobsBoundary)}},
		{name: "boundary: create a version, harmless", mine: []string{allow("iam:CreatePolicyVersion", pol+"b")}, setup: bound(allow("iam:*", "*"))},
		{name: "boundary: switch", mine: []string{allow("iam:SetDefaultPolicyVersion", pol+"b")}, his: []string{get}, setup: bound(allow("iam:*", "*"), allow("iam:*", "*"), allow("s3:*", "*")), want: []string{line("SetDefaultPolicyVersion", pol+"b", bobsBoundary)}},
		{name: "boundary: switch, none allows it", mine: []string{allow("iam:SetDefaultPolicyVersion", pol+"b")}, his: []string{get}, setup: bound(allow("iam:*", "*"), allow("iam:*", "*"), allow("sqs:*", "*"))},
		{name: "boundary: switch, versions unknown", mine: []string{allow("iam:SetDefaultPolicyVersion", pol+"b")}, his: []string{get}, setup: bound(allow("iam:*", "*")), want: []string{line("SetDefaultPolicyVersion", pol+"b", bobsBoundary)}},
		{name: "boundary: of AWS, no versions", mine: []string{allow("iam:CreatePolicyVersion", "*"), allow("iam:SetDefaultPolicyVersion", "*")}, setup: func(t *testing.T, db *sql.DB, _, bob string) {
			inline(t, db, "iam_user", bob, get)
			const arn = "arn:aws:iam::aws:policy/IAMReadOnlyAccess"
			exec(t, db, `INSERT INTO iam_policy VALUES (?, 'IAMReadOnlyAccess', ?)`, arn, allow("iam:Get*", "*"))
			setBoundary(t, db, "iam_user", bob, arn)
		}},

		{name: "group: detach", mine: []string{allow("iam:DetachGroupPolicy", team)}, his: []string{get}, setup: inTeam(denyAll, ""), want: []string{line("DetachGroupPolicy", team, bobsDeny)}},
		{name: "group: delete", mine: []string{allow("iam:DeleteGroupPolicy", team)}, his: []string{get}, setup: inTeam("", denyAll), want: []string{line("DeleteGroupPolicy", team, bobsDeny)}},
		{name: "group: remove the user", mine: []string{allow("iam:RemoveUserFromGroup", team)}, his: []string{get}, setup: inTeam(denyAll, denyAll), want: []string{line("RemoveUserFromGroup", team, bobsDeny)}},
		{name: "group: remove the user, on the user", mine: []string{allow("iam:RemoveUserFromGroup", bob)}, his: []string{get}, setup: inTeam(denyAll, "")},
		{name: "group: the Allow goes too", mine: []string{allow("iam:RemoveUserFromGroup", team)}, setup: inTeam(denyAll, get)},
		{name: "group: detach the Deny, its Allow stays", mine: []string{allow("iam:RemoveUserFromGroup", team), allow("iam:DetachGroupPolicy", team)}, setup: inTeam(denyAll, get), want: []string{line("DetachGroupPolicy", team, bobsDeny)}},
		{name: "group: its Allow is needed, another Deny goes", mine: []string{allow("iam:RemoveUserFromGroup", team), allow("iam:DetachUserPolicy", bob)}, his: []string{denyGet},
			setup: inTeam(`{"Statement":[{"Effect":"Deny","Action":"sqs:*","Resource":"*"}]}`, policyDoc("", `{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}`, `{"Effect":"Deny","Action":"sns:*","Resource":"*"}`)), want: []string{line("DetachUserPolicy", bob, itsDeny)}},
		{name: "group: harmless", mine: []string{allow("iam:RemoveUserFromGroup", team), allow("iam:DetachGroupPolicy", team)}, setup: inTeam(denyAll, "")},

		{name: "version: create", mine: []string{allow("iam:CreatePolicyVersion", pol+"bob1")}, his: []string{all, denyAll}, want: []string{"the principal can iam:CreatePolicyVersion on " + pol + "bob1"}},
		{name: "version: switch", mine: []string{allow("iam:SetDefaultPolicyVersion", pol+"bob1")}, his: []string{all, denyAll}, setup: versions("bob1", denyAll, `{"Statement":[]}`), want: []string{line("SetDefaultPolicyVersion", pol+"bob1", bobsDeny)}},
		{name: "version: switch, it blocks as much", mine: []string{allow("iam:SetDefaultPolicyVersion", pol+"bob1")}, his: []string{all, denyAll}, setup: versions("bob1", denyAll, denyAll)},
		{name: "version: switch, harmless", mine: []string{allow("iam:SetDefaultPolicyVersion", pol+"bob0")}, his: []string{denyAll}, setup: versions("bob0", denyAll, `{"Statement":[]}`)},
		{name: "version: switch, the Allow is in the same policy", mine: []string{allow("iam:SetDefaultPolicyVersion", pol+"bob0")}, his: []string{both}, setup: versions("bob0", both, get), want: []string{line("SetDefaultPolicyVersion", pol+"bob0", bobsDeny)}},
		{name: "version: switch, a Deny blocks what it allows", mine: []string{allow("iam:SetDefaultPolicyVersion", pol+"bob0")}, his: []string{`{"Statement":[]}`, denyAll}, setup: versions("bob0", `{"Statement":[]}`, get)},

		{name: "chain: the role's Deny", mine: []string{allow("iam:DetachRolePolicy", acct+"role/weak")}, setup: weak(bob, get, denyAll),
			want: []string{"it can assume " + acct + "role/weak", line("DetachRolePolicy", acct+"role/weak", itsDeny)}},
		{name: "chain: the role is harmless", mine: []string{allow("iam:DetachRolePolicy", "*")}, setup: weak(bob, denyAll)},
		{name: "chain: a role that bob can't assume", mine: []string{allow("iam:DetachRolePolicy", "*")}, setup: weak(acct+"user/carol", get, denyAll)},
		{name: "chain: the role's boundary", mine: []string{allow("iam:DeleteRolePermissionsBoundary", "*")}, setup: func(t *testing.T, db *sql.DB, u, b string) {
			weak(bob, get)(t, db, u, b)
			setBoundary(t, db, "iam_role", acct+"role/weak", managed(t, db, "b", allow("iam:*", "*")))
		}, want: []string{"it can assume " + acct + "role/weak", line("DeleteRolePermissionsBoundary", acct+"role/weak", itsBoundary)}},
		{name: "chain: bob's Deny keeps it from the role", mine: []string{allow("iam:DetachUserPolicy", bob)}, his: []string{denyAll}, setup: weak(bob, get),
			want: []string{"it can assume " + acct + "role/weak", line("DetachUserPolicy", bob, itsDeny)}},
		{name: "chain: bob's Deny keeps it from a harmless role", mine: []string{allow("iam:DetachUserPolicy", bob)}, his: []string{denyAll}, setup: weak(bob)},
		{name: "chain: another version lets bob assume the role", mine: []string{allow("sts:AssumeRole", "*"), allow("iam:SetDefaultPolicyVersion", "*")}, his: []string{`{"Statement":[]}`}, setup: func(t *testing.T, db *sql.DB, u, b string) {
			weak(acct+"root", get)(t, db, u, b)
			versions("bob0", `{"Statement":[]}`, allow("sts:AssumeRole", "*"))(t, db, u, b)
		}, want: []string{"it can assume " + acct + "role/weak", "the principal can iam:SetDefaultPolicyVersion on " + pol + "bob0"}},
		{name: "chain: a role on the way is blocked", mine: []string{allow("iam:DetachRolePolicy", "*")}, setup: func(t *testing.T, db *sql.DB, u, b string) {
			weak(bob, denyAll)(t, db, u, b)
			strong(t, db, serviceRole(t, db, "strong", trustAWS(acct+"role/weak")))
		}, want: []string{"it can assume " + strongRole, line("DetachRolePolicy", acct+"role/weak", itsDeny)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, u := moreCase{mine: c.mine, his: c.his, setup: c.setup}.run(t)
			if got := deltaOf(t, s, u, "create_access_key"); !slices.Equal(got, c.want) {
				t.Errorf("permission_delta %q, want %q", got, c.want)
			}
			if got := s.Evidence(u, "create_access_key") != nil; got != (c.want != nil) {
				t.Errorf("open %v", got)
			}
		})
	}
}

// The same on every path that compares, for a user, a group and a role.
func TestRemovedDenyOnEveryPath(t *testing.T) {
	for _, path := range comparedPaths(t) {
		kind := map[string]string{"group": "Group", "other_user": "User"}[path.Target]
		if kind == "" {
			kind = "Role"
		}
		for _, may := range []bool{false, true} {
			db := newDB(t)
			actions := path.Actions
			if may {
				actions = append([]string{"iam:Detach" + kind + "Policy"}, actions...)
			}
			u := user(t, db, "u", managed(t, db, "p", statement1(actions...)))
			tg := target(t, db, path, "target", managed(t, db, "get", readObjects), managed(t, db, "deny", denyAll))
			var want []string
			if may {
				want = []string{"the principal can iam:Detach" + kind + "Policy on " + tg + ", which removes its Deny"}
			}
			if got := deltaOf(t, run(t, db), u, path.Field); !slices.Equal(got, want) {
				t.Errorf("%s, may detach %v: permission_delta %q, want %q", path.PathfindingID, may, got, want)
			}
		}
	}
}

// Who joins a group keeps its own Deny: it's not the group's.
func TestOwnDenyStaysWhenJoining(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u", managed(t, db, "p", statement1("iam:AddUserToGroup", "iam:DetachUserPolicy")), managed(t, db, "deny", `{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`))
	group(t, db, "g", managed(t, db, "get", readObjects))
	if g := run(t, db).Evidence(u, "add_user_to_group"); g != nil {
		t.Errorf("grants %+v, want none", g)
	}
}

// Four policies with five versions each make too many mixes to try. The last one
// then counts as if it blocked nothing, although it does in every version.
func TestTooManyVersionsCountAsMore(t *testing.T) {
	for n, open := range map[int]bool{2: false, 4: true} {
		his := make([]string, n)
		for i := range his {
			his[i] = `{"Statement":[{"Effect":"Deny","Action":"sqs:*","Resource":"*"}]}`
		}
		his[n-1] = denyAll
		s, u := moreCase{mine: []string{allow("iam:SetDefaultPolicyVersion", acct+"policy/bob*")}, his: append(slices.Clone(his), readObjects), setup: func(t *testing.T, db *sql.DB, _, _ string) {
			for i, d := range append(his, readObjects) {
				for v := range 5 {
					addVersion(t, db, fmt.Sprintf("%spolicy/bob%d", acct, i), fmt.Sprint("v", v), v == 0, d)
				}
			}
		}}.run(t)
		if g := s.Evidence(u, "create_access_key"); (g != nil) != open {
			t.Errorf("%d policies: %+v, want open %v", n, g, open)
		}
	}
}

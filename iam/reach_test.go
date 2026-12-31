package iam

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// reachesOf lists what each open field of an asset says about where it leads.
func reachesOf(t *testing.T, s *Snapshot, asset string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for field, f := range escalation(t, s, asset) {
		if f["present"] == true {
			out[field], _ = f["reaches"].(string)
		} else if _, ok := f["reaches"]; ok {
			t.Errorf("%s %s is closed and has reaches", asset, field)
		}
	}
	return out
}

func TestReaches(t *testing.T) {
	const r, u, g = acct + "role/", acct + "user/", acct + "group/"
	const lambda = "iam:PassRole lambda:CreateFunction lambda:InvokeFunction"
	const key, pass, assume = "iam:CreateAccessKey", "passrole_createfunction", "sts:AssumeRole"
	type setup = func(t *testing.T, db *sql.DB)
	inline := func(t *testing.T, db *sql.DB, arn string, stmts ...string) {
		kind, _, _ := strings.Cut(strings.TrimPrefix(arn, acct), "/")
		exec(t, db, `UPDATE iam_`+kind+` SET inline_policies = json_array(json_object('PolicyName', 'p', 'PolicyDocument', ?)) WHERE arn = ?`, policyDoc("", stmts...), arn)
	}
	bob := func(stmts ...string) setup {
		return func(t *testing.T, db *sql.DB) { inline(t, db, user(t, db, "bob"), stmts...) }
	}
	fn := func(stmts ...string) setup { // a role for functions
		return func(t *testing.T, db *sql.DB) {
			inline(t, db, serviceRole(t, db, "fn", trusts(`"lambda.amazonaws.com"`)), stmts...)
		}
	}
	trusting := func(name, who string, stmts ...string) setup {
		return func(t *testing.T, db *sql.DB) { inline(t, db, serviceRole(t, db, name, trustAWS(who)), stmts...) }
	}
	bounded := func(stmts ...string) setup {
		return func(t *testing.T, db *sql.DB) {
			setBoundary(t, db, "iam_user", u+"u", managed(t, db, "limit", policyDoc("", stmts...)))
		}
	}
	version := func(stmts ...string) setup {
		return func(t *testing.T, db *sql.DB) {
			p := managed(t, db, "two", policyDoc("", can("iam:SetDefaultPolicyVersion", "*")))
			addVersion(t, db, p, "v1", true, policyDoc("", can("iam:SetDefaultPolicyVersion", "*")))
			addVersion(t, db, p, "v2", false, policyDoc("", stmts...))
			exec(t, db, `UPDATE iam_user SET attached_policy_arns = json_array(?) WHERE arn = ?`, p, u+"u")
		}
	}
	const logs, objects, full = "logs:PutLogEvents", "s3:GetObject", "*"
	for _, c := range []struct {
		name  string
		mine  []string
		setup []setup
		want  map[string]string // each field that is open
	}{
		{"report: a new role", []string{can("iam:CreateRole iam:AttachRolePolicy", "*")}, nil, map[string]string{"attach_role_policy": "admin"}},
		{"report: a new group", []string{can("iam:CreateGroup iam:AttachGroupPolicy iam:AddUserToGroup", "*")}, nil, map[string]string{"add_user_to_group": "admin"}},

		{"pass: an admin role", []string{can(lambda, "*")}, []setup{fn(can(full, "*"))}, map[string]string{pass: "admin"}},
		{"pass: one that reads", []string{can(lambda, "*")}, []setup{fn(can(objects, "*"))}, map[string]string{pass: "sensitive"}},
		{"pass: one that writes logs", []string{can(lambda, "*")}, []setup{fn(can(logs, "*"))}, map[string]string{pass: "limited"}},
		{"pass: one that may create a role", []string{can(lambda, "*")}, []setup{fn(can("iam:CreateRole iam:PutRolePolicy", "*"))}, map[string]string{pass: "admin"}},
		{"pass: the most of two", []string{can(lambda, "*")}, []setup{fn(can(logs, "*")), func(t *testing.T, db *sql.DB) {
			inline(t, db, serviceRole(t, db, "fn2", trusts(`"lambda.amazonaws.com"`)), can("kms:Decrypt", "*"))
		}}, map[string]string{pass: "sensitive"}},

		{"a function whose role isn't known", []string{can("lambda:UpdateFunctionCode", "*")}, nil, map[string]string{"editlambda": "unknown"}},
		{"the same, an admin role is there", []string{can("lambda:UpdateFunctionCode", "*")}, []setup{fn(can(full, "*"))}, map[string]string{"editlambda": "unknown"}},

		{"key: writes logs", []string{can(key, u+"bob")}, []setup{bob(can(logs, "*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: reads one secret", []string{can(key, u+"bob")}, []setup{bob(can("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-1:000000000000:secret:x"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: reads by a pattern", []string{can(key, u+"bob")}, []setup{bob(can("dynamodb:*", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: is denied to read", []string{can(key, u+"bob")}, []setup{bob(can("s3:Get*", "*"), cannot("s3:*", "*"))}, nil},
		{"key: is denied to read, and writes", []string{can(key, u+"bob")}, []setup{bob(can("s3:Get* "+logs, "*"), cannot("s3:*", "*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: is denied one object", []string{can(key, u+"bob")}, []setup{bob(can(objects, "*"), cannot("s3:*", "arn:aws:s3:::b/x"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: assumes an admin", []string{can(key, u+"bob")}, []setup{bob(can(logs, "*")), trusting("a", u+"bob", can(full, "*"))}, map[string]string{"create_access_key": "admin"}},
		{"key: assumes one that assumes an admin", []string{can(key, u+"bob")}, []setup{bob(can(logs, "*")), trusting("a", u+"bob", can(logs, "*")), trusting("b", r+"a", can(full, "*"))}, map[string]string{"create_access_key": "admin"}},
		{"key: assumes a reader", []string{can(key, u+"bob")}, []setup{bob(can(logs, "*")), trusting("a", u+"bob", can(objects, "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: changes a function", []string{can(key, u+"bob")}, []setup{bob(can("lambda:UpdateFunctionCode", "*"))}, map[string]string{"create_access_key": "unknown"}},
		{"key: assumes a role of another account", []string{can(key, u+"bob")}, []setup{bob(can(assume, "arn:aws:iam::111111111111:role/x"))}, map[string]string{"create_access_key": "unknown"}},
		{"key: may assume a role of this account that doesn't trust", []string{can(key, u+"bob")}, []setup{bob(can(assume, r+"*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: the principal can raise bob", []string{can(key+" iam:PutUserPolicy", u+"bob")}, []setup{bob()}, map[string]string{"create_access_key": "admin", "put_user_policy_access_key": "admin", "put_user_policy": "admin"}},
		{"key: the principal can put bob in a group that reads", []string{can(key, u+"bob"), can("iam:AddUserToGroup", g+"*")}, []setup{bob(can(logs, "*")), func(t *testing.T, db *sql.DB) {
			inline(t, db, group(t, db, "readers"), can(objects, "*"))
		}}, map[string]string{"create_access_key": "sensitive", "add_user_to_group": "sensitive"}},

		{"key: the same, and the principal can also make an admin", []string{can(key, u+"bob"), can("iam:AddUserToGroup", g+"*"), can("iam:CreateRole iam:PutRolePolicy", r+"*")}, []setup{bob(can(logs, "*")), func(t *testing.T, db *sql.DB) {
			inline(t, db, group(t, db, "readers"), can(objects, "*"))
		}}, map[string]string{"create_access_key": "sensitive", "add_user_to_group": "sensitive", "put_role_policy": "admin"}},
		{"both have a part: the principal attaches, bob assumes", []string{can(key, u+"bob"), can("iam:AttachRolePolicy", r+"x")}, []setup{bob(can(logs, "*")), trusting("x", u+"bob")}, map[string]string{"create_access_key": "admin", "attach_role_policy": "admin"}},
		{"both have a part: two paths", []string{can(key, u+"bob"), can("iam:UpdateAssumeRolePolicy", r+"x")}, []setup{bob(can("iam:CreateRole", "*")), trusting("x", u+"gone", can("iam:AttachRolePolicy", r+"new-*"))}, map[string]string{"create_access_key": "admin", "update_trust_policy": "admin"}},
		{"the principal can raise bob once its own Deny is off", []string{can(key, u+"bob"), can("iam:PutUserPolicy", u+"bob"), can("iam:DetachUserPolicy", u+"u")}, []setup{bob(can(logs, "*")), func(t *testing.T, db *sql.DB) {
			exec(t, db, `UPDATE iam_user SET attached_policy_arns = json_array(?) WHERE arn = ?`, managed(t, db, "no", policyDoc("", cannot("iam:PutUserPolicy", "*"))), u+"u")
		}}, map[string]string{"create_access_key": "admin", "put_user_policy_access_key": "admin", "put_user_policy": "admin"}},
		{"bob can make a role anew that it can assume", []string{can(key, u+"bob")}, []setup{bob(can("iam:DeleteRolePolicy iam:DeleteRole iam:CreateRole iam:AttachRolePolicy", r+"x")), trusting("x", u+"bob"), func(t *testing.T, db *sql.DB) {
			exec(t, db, `UPDATE iam_role SET permissions_boundary_arn = ? WHERE arn = ?`, managed(t, db, "limit", policyDoc("", can(logs, "*"))), r+"x")
		}}, map[string]string{"create_access_key": "admin"}},
		{"another path to an admin doesn't count", []string{can(key, u+"bob"), can("iam:UpdateAssumeRolePolicy", r+"x")}, []setup{bob(can(logs, "*")), trusting("x", u+"gone", can(full, "*"))}, map[string]string{"create_access_key": "limited", "update_trust_policy": "admin"}},
		{"what the principal has itself doesn't count", []string{can(key, u+"bob"), can(objects, "*")}, []setup{bob(can(logs, "*"))}, map[string]string{"create_access_key": "limited"}},

		{"itself", []string{can("iam:PutUserPolicy", u+"u")}, nil, map[string]string{"put_user_policy_self": "admin", "put_user_policy": "admin"}},
		{"itself, the boundary lets it read", []string{can("iam:PutUserPolicy", u+"u")}, []setup{bounded(can("iam:PutUserPolicy s3:*", "*"))}, map[string]string{"put_user_policy_self": "sensitive", "put_user_policy": "sensitive"}},
		{"itself, the boundary lets it write logs", []string{can("iam:PutUserPolicy", u+"u")}, []setup{bounded(can("iam:PutUserPolicy "+logs, "*"))}, map[string]string{"put_user_policy_self": "limited", "put_user_policy": "limited"}},
		{"another version reads", nil, []setup{version(can(objects, "*"))}, map[string]string{"create_policy_version": "sensitive"}},
		{"another version writes logs", nil, []setup{version(can(logs, "*"))}, map[string]string{"create_policy_version": "limited"}},
		{"another version may do all in IAM", nil, []setup{version(can("iam:*", "*"))}, map[string]string{"create_policy_version": "admin"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			me := user(t, db, "u")
			if c.mine != nil {
				inline(t, db, me, c.mine...)
			}
			for _, f := range c.setup {
				f(t, db)
			}
			if got := reachesOf(t, run(t, db), me); !maps.Equal(got, c.want) {
				t.Errorf("reaches %v, want %v", got, c.want)
			}
		})
	}
}

// What reached the bound is unknown, unless a target is surely an admin.
func TestReachesAboveTheBound(t *testing.T) {
	db := newDB(t)
	me := user(t, db, "u", managed(t, db, "u", policyDoc("", can("iam:CreateAccessKey iam:UpdateAssumeRolePolicy", "*"))))
	user(t, db, "root", managed(t, db, "all", allow("*", "*")))
	role(t, db, "r", managed(t, db, "logs", allow("logs:PutLogEvents", "*")))
	want := map[string]string{"create_access_key": "admin", "update_trust_policy": "limited"}
	if got := reachesOf(t, run(t, db), me); !maps.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	want = map[string]string{"create_access_key": "unknown", "update_trust_policy": "unknown"}
	if got := reachesOf(t, transformed(t, db, 1), me); !maps.Equal(got, want) {
		t.Errorf("with one step: %v, want %v", got, want)
	}
	seen := false
	for steps := 50; steps < 20_000 && !seen; steps += 50 {
		s := transformed(t, db, steps)
		got := reachesOf(t, s, me)["create_access_key"]
		if got != "admin" && got != "unknown" {
			t.Fatalf("with %d steps: %s", steps, got)
		}
		seen = got == "admin" && slices.Contains(unsettledFields(s), me+" create_access_key")
	}
	if !seen {
		t.Error("no number of steps finds the admin and doesn't work out the path")
	}
}

// The own states of u alone take more steps than there are, but as captured it can
// add a policy to itself, and nothing blocks that.
func TestReachesWithTooManyStates(t *testing.T) {
	db := newDB(t)
	mine := []string{managed(t, db, "all", statement1("iam:*"))}
	for i := range 9 {
		mine = append(mine, managed(t, db, fmt.Sprint("no", i), policyDoc("", cannot(fmt.Sprint("sqs:X", i), "*"))))
	}
	me := user(t, db, "u", mine...)
	s := transformed(t, db, 60_000)
	if got := reachesOf(t, s, me)["put_user_policy_self"]; got != "admin" || !slices.Contains(unsettledFields(s), me+" put_user_policy_self") {
		t.Errorf("reaches %s, not worked out: %q", got, unsettledFields(s))
	}
}

func TestSensitiveActions(t *testing.T) {
	var list struct {
		Chosen  string
		Actions map[string]string
		Out     map[string]string `json:"left_out"`
	}
	if err := json.Unmarshal(sensitiveJSON, &list); err != nil {
		t.Fatal(err)
	}
	if list.Chosen == "" || len(list.Out) == 0 {
		t.Error("it has to say how the actions were chosen, and which are left out")
	}
	form := regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z]+$`)
	for action, reads := range list.Actions {
		if !form.MatchString(action) || reads == "" {
			t.Errorf("%q: %q", action, reads)
		}
	}
	for _, action := range []string{"secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt", "s3:GetObject", "dynamodb:GetItem"} {
		if list.Actions[action] == "" {
			t.Errorf("%s isn't there", action)
		}
	}
}

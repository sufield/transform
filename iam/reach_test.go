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
		{"key: shares a bucket", []string{can(key, u+"bob")}, []setup{bob(can("s3:PutBucketPolicy", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: opens a key", []string{can(key, u+"bob")}, []setup{bob(can("kms:CreateGrant", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: reads the code of a function", []string{can(key, u+"bob")}, []setup{bob(can("lambda:GetFunction", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: reads the settings of a function", []string{can(key, u+"bob")}, []setup{bob(can("lambda:GetFunctionConfiguration", "*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: only deletes buckets", []string{can(key, u+"bob")}, []setup{bob(can("s3:DeleteBucket", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: only stops CloudTrail", []string{can(key, u+"bob")}, []setup{bob(can("cloudtrail:StopLogging", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: only stops instances", []string{can(key, u+"bob")}, []setup{bob(can("ec2:TerminateInstances", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: deletes, but a Deny covers every resource", []string{can(key, u+"bob")}, []setup{bob(can("s3:DeleteBucket "+logs, "*"), cannot("s3:DeleteBucket", "*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: only detaches an organization policy", []string{can(key, u+"bob")}, []setup{bob(can("organizations:DetachPolicy", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: only removes a backup lock", []string{can(key, u+"bob")}, []setup{bob(can("backup:DeleteBackupVaultLockConfiguration", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: only turns off MFA, opens or attaches a security group and changes an API", []string{can(key, u+"bob")}, []setup{bob(can("iam:DeactivateMFADevice ec2:AuthorizeSecurityGroupIngress ec2:ModifySecurityGroupRules ec2:ModifyNetworkInterfaceAttribute elasticloadbalancing:SetSecurityGroups apigateway:PATCH apigateway:PUT", "*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: attaches a security group or turns off the protection from termination", []string{can(key, u+"bob")}, []setup{bob(can("ec2:ModifyInstanceAttribute", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: only reads vectors", []string{can(key, u+"bob")}, []setup{bob(can("s3vectors:GetVectors", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: only queries vectors", []string{can(key, u+"bob")}, []setup{bob(can("s3vectors:QueryVectors", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: only mounts a file system of S3 Files", []string{can(key, u+"bob")}, []setup{bob(can("s3files:ClientMount", "*"))}, map[string]string{"create_access_key": "sensitive"}},
		{"key: only deletes a route", []string{can(key, u+"bob")}, []setup{bob(can("ec2:DeleteRoute", "*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: removes a guard, but a Deny covers every resource", []string{can(key, u+"bob")}, []setup{bob(can("s3:PutBucketVersioning "+logs, "*"), cannot("s3:PutBucketVersioning", "*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: only writes data", []string{can(key, u+"bob")}, []setup{bob(can("s3:PutObject dynamodb:PutItem", "*"))}, map[string]string{"create_access_key": "limited"}},
		{"key: only the network interfaces of a function", []string{can(key, u+"bob")}, []setup{bob(can("ec2:CreateNetworkInterface ec2:DeleteNetworkInterface", "*"))}, map[string]string{"create_access_key": "limited"}},
		{"pass: one that deletes", []string{can(lambda, "*")}, []setup{fn(can("kms:ScheduleKeyDeletion", "*"))}, map[string]string{pass: "sensitive"}},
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

// unknown is higher than sensitive, so stored_data says what is sure.
func TestStoredData(t *testing.T) {
	const r, u = acct + "role/", acct + "user/"
	const code, objects, key = "lambda:UpdateFunctionCode", "s3:GetObject", "iam:CreateAccessKey"
	mfa := `{"Bool":{"aws:MultiFactorAuthPresent":"true"}}`
	inline := func(t *testing.T, db *sql.DB, kind, arn string, stmts ...string) {
		exec(t, db, `UPDATE iam_`+kind+` SET inline_policies = json_array(json_object('PolicyName', 'p', 'PolicyDocument', ?)) WHERE arn = ?`, policyDoc("", stmts...), arn)
	}
	for _, c := range []struct {
		name      string
		mine, bob []string
		x         []string // role x, which trusts bob
		want      string   // of create_access_key
		level     string
	}{
		{name: "reads", bob: []string{can(code, "*"), can(objects, "*")}, want: u + "bob may s3:GetObject", level: "unknown"},
		{name: "reads one bucket", bob: []string{can(code, "*"), can(objects, "arn:aws:s3:::b/*")}, want: u + "bob may s3:GetObject", level: "unknown"},
		{name: "opens", bob: []string{can(code, "*"), can("kms:PutKeyPolicy", "*")}, want: u + "bob may kms:PutKeyPolicy", level: "unknown"},
		{name: "deletes, which is not about reading", bob: []string{can(code, "*"), can("s3:DeleteObject cloudtrail:StopLogging s3:DeleteBucketPolicy", "*")}, level: "unknown"},
		{name: "reads before opens", bob: []string{can(code, "*"), can("kms:PutKeyPolicy sqs:ReceiveMessage", "*")}, want: u + "bob may sqs:ReceiveMessage", level: "unknown"},
		{name: "another one reads", bob: []string{can(code, "*")}, x: []string{can(objects, "*")}, want: r + "x may s3:GetObject", level: "unknown"},
		{name: "a role of another account, and reads", bob: []string{can("sts:AssumeRole", "arn:aws:iam::111111111111:role/x"), can(objects, "*")}, want: u + "bob may s3:GetObject", level: "unknown"},
		{name: "nobody reads", bob: []string{can(code, "*")}, level: "unknown"},
		{name: "it is denied", bob: []string{can(code, "*"), can(objects, "*"), cannot("s3:*", "*")}, level: "unknown"},
		{name: "the one bucket is denied", bob: []string{can(code, "*"), can(objects, "arn:aws:s3:::b/*"), cannot("s3:*", "arn:aws:s3:::b/*")}, level: "unknown"},
		{name: "one object is denied", bob: []string{can(code, "*"), can(objects, "*"), cannot("s3:*", "arn:aws:s3:::b/x")}, want: u + "bob may s3:GetObject", level: "unknown"},
		{name: "only with MFA", bob: []string{can(code, "*"), onlyIf(objects, "*", mfa)}, level: "unknown"},
		{name: "a Deny without MFA", bob: []string{can(code, "*"), can(objects, "*"), strings.TrimSuffix(cannot("s3:*", "*"), "}") + `,"Condition":` + mfa + `}`}, level: "unknown"},
		{name: "a key only with MFA", mine: []string{onlyIf(key, u+"bob", mfa)}, bob: []string{can(code, "*"), can(objects, "*")}, level: "unknown"},
		{name: "resources of another service", bob: []string{can(code, "*"), can("*", "arn:aws:sns:*:*:*")}, want: u + "bob may sns:Subscribe", level: "unknown"},
		{name: "a bucket and not its objects", bob: []string{can(code, "*"), can(objects, "arn:aws:s3:::b")}, level: "unknown"},
		{name: "a function whose role may read", bob: []string{can(code, "*")}, level: "unknown"},
		{name: "not unknown", bob: []string{can(objects, "*")}, level: "sensitive"},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			me := user(t, db, "u")
			if c.mine == nil {
				c.mine = []string{can(key, u+"bob")}
			}
			inline(t, db, "user", me, c.mine...)
			inline(t, db, "user", user(t, db, "bob"), c.bob...)
			serviceRole(t, db, "x", trustAWS(u+"bob"))
			if c.x != nil {
				inline(t, db, "role", r+"x", c.x...)
			}
			fn := serviceRole(t, db, "fn", trusts(`"lambda.amazonaws.com"`))
			inline(t, db, "role", fn, can("dynamodb:GetItem", "*"))
			f := escalation(t, run(t, db), me)["create_access_key"]
			if got, _ := f["stored_data"].(string); got != c.want || f["reaches"] != c.level {
				t.Errorf("%v, stored_data %q, want %q", f["reaches"], got, c.want)
			}
		})
	}
}

// Above the bound the path is unknown, and what is sure is still said.
func TestStoredDataAboveTheBound(t *testing.T) {
	db := newDB(t)
	me := user(t, db, "u", managed(t, db, "u", policyDoc("", can("iam:CreateAccessKey", "*"))))
	user(t, db, "bob", managed(t, db, "bob", policyDoc("", can("s3:GetObject iam:DetachUserPolicy", "*"))))
	for i := range 6 {
		user(t, db, fmt.Sprint("x", i), managed(t, db, fmt.Sprint("x", i), policyDoc("", can("iam:CreateAccessKey", "*"), cannot("sqs:*", "*"))))
	}
	seen := false
	for steps := 200; steps < 200_000 && !seen; steps += steps / 10 {
		f := escalation(t, transformed(t, db, steps), me)["create_access_key"]
		data, has := f["stored_data"].(string)
		if has && (f["reaches"] != "unknown" || !strings.HasSuffix(data, " may s3:GetObject")) {
			t.Fatalf("with %d steps: %v, %q", steps, f["reaches"], data)
		}
		seen = has
	}
	if !seen {
		t.Error("no number of steps leaves the path unknown and finds who reads")
	}
}

func TestSensitiveActions(t *testing.T) {
	var list struct {
		Chosen   string
		Actions  map[string]string
		Opens    map[string]string
		Destroys map[string]string
		Guards   map[string]string
		On       map[string][]string
		Out      map[string]string `json:"left_out"`
	}
	if err := json.Unmarshal(sensitiveJSON, &list); err != nil {
		t.Fatal(err)
	}
	if list.Chosen == "" || len(list.Out) == 0 {
		t.Error("it has to say how the actions were chosen, and which are left out")
	}
	form := regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z0-9]+$`)
	out := map[string]bool{}
	for actions := range list.Out {
		for _, action := range strings.Split(actions, ", ") {
			out[action] = true
		}
	}
	seen := map[string]bool{}
	for name, actions := range map[string]map[string]string{"actions": list.Actions, "opens": list.Opens, "destroys": list.Destroys, "guards": list.Guards} {
		for action, why := range actions {
			if !form.MatchString(action) || why == "" {
				t.Errorf("%q: %q", action, why)
			}
			if seen[action] || out[action] {
				t.Errorf("%s is there twice", action)
			}
			if seen[action] = true; (len(list.On[action]) > 0) != (name == "actions" || name == "opens") {
				t.Errorf("%s of %s: on is %q", action, name, list.On[action])
			}
		}
	}
	for _, action := range strings.Fields(`s3:DeleteBucket s3:DeleteObject rds:DeleteDBInstance dynamodb:DeleteTable
		kms:ScheduleKeyDeletion cloudtrail:StopLogging guardduty:DeleteDetector ec2:TerminateInstances`) {
		if list.Destroys[action] == "" {
			t.Errorf("%s isn't there", action)
		}
	}
	for _, action := range strings.Fields(`organizations:DetachPolicy organizations:DeletePolicy backup:DeleteBackupVaultLockConfiguration
		s3:PutBucketVersioning s3:PutBucketPublicAccessBlock s3:BypassGovernanceRetention s3:DeleteBucketPolicy`) {
		if list.Guards[action] == "" {
			t.Errorf("%s isn't there", action)
		}
	}
	for _, action := range []string{"s3:PutObject", "dynamodb:PutItem", "ec2:DeleteRoute", "iam:DeleteUser", "iam:DeleteRole", "iam:DeactivateMFADevice", "ec2:AuthorizeSecurityGroupIngress", "apigateway:PATCH", "apigateway:PUT", "ec2:ModifyNetworkInterfaceAttribute"} {
		if !out[action] {
			t.Errorf("no reason why %s is left out", action)
		}
	}
	for _, action := range []string{"s3:PutBucketPolicy", "kms:PutKeyPolicy", "kms:CreateGrant", "secretsmanager:PutResourcePolicy"} {
		if list.Opens[action] == "" {
			t.Errorf("%s isn't there", action)
		}
	}
	for _, action := range []string{"lambda:GetFunction", "secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt", "s3:GetObject", "dynamodb:GetItem"} {
		if list.Actions[action] == "" {
			t.Errorf("%s isn't there", action)
		}
	}
}

package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"slices"
	"testing"
)

func group(t *testing.T, db *sql.DB, name string, attached ...string) string {
	arn := acct + "group/" + name
	a, _ := json.Marshal(attached)
	exec(t, db, `INSERT INTO iam_group (arn, name, attached_policy_arns) VALUES (?, ?, ?)`, arn, name, string(a))
	return arn
}

// member puts a user in groups (Steampipe's iam_user.groups shape).
func member(t *testing.T, db *sql.DB, userARN string, groupARNs ...string) {
	var gs []map[string]string
	for _, g := range groupARNs {
		gs = append(gs, map[string]string{"Arn": g, "GroupName": g[len(acct+"group/"):]})
	}
	b, _ := json.Marshal(gs)
	exec(t, db, `UPDATE iam_user SET groups = ? WHERE arn = ?`, string(b), userARN)
}

func role(t *testing.T, db *sql.DB, name string, attached ...string) string {
	arn := acct + "role/" + name
	a, _ := json.Marshal(attached)
	exec(t, db, `INSERT INTO iam_role (arn, name, assume_role_policy, attached_policy_arns) VALUES (?, ?, '{"Statement":[]}', ?)`, arn, name, string(a))
	return arn
}

func allow(action, resource string) string {
	return `{"Statement":[{"Effect":"Allow","Action":"` + action + `","Resource":"` + resource + `"}]}`
}

func targets(t *testing.T, s *Snapshot, asset, field string) []string {
	t.Helper()
	return targetSet(s.Evidence(asset, field)) // sorted union over all actions' grants
}

// escalation returns the obs.v0.1 escalation object of one asset.
func escalation(t *testing.T, s *Snapshot, asset string) map[string]map[string]any {
	t.Helper()
	r, _ := s.Reader()
	b, _ := io.ReadAll(r)
	var obs struct {
		Assets []struct {
			ID         string
			Properties struct {
				Identity struct {
					Escalation map[string]map[string]any
				}
			}
		}
	}
	json.Unmarshal(b, &obs)
	for _, a := range obs.Assets {
		if a.ID == asset {
			return a.Properties.Identity.Escalation
		}
	}
	t.Fatalf("no asset %s", asset)
	return nil
}

func TestOwnUserOnlyForUsers(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p7", allow("iam:AttachUserPolicy", "*"))
	u := user(t, db, "u", pol)
	r := role(t, db, "r", pol)
	s := run(t, db)
	if got := targets(t, s, u, "attach_user_policy_self"); !slices.Equal(got, []string{u}) {
		t.Errorf("user targets = %v, want itself", got)
	}
	if s.Evidence(r, "attach_user_policy_self") != nil {
		t.Error("a role has no own user")
	}
}

func TestOwnGroupNeedsMembership(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p8", allow("iam:AttachGroupPolicy", "*"))
	mine := group(t, db, "mine")
	group(t, db, "other")
	in := user(t, db, "in", pol)
	out := user(t, db, "out", pol)
	member(t, db, in, mine)
	s := run(t, db)
	if got := targets(t, s, in, "attach_group_policy"); !slices.Equal(got, []string{mine}) {
		t.Errorf("member targets = %v, want only its group", got)
	}
	if s.Evidence(out, "attach_group_policy") != nil {
		t.Error("a user in no group reached a group")
	}
}

func TestAnyGroupForAddUserToGroup(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p13", allow("iam:AddUserToGroup", "*"))
	g := group(t, db, "admins")
	u := user(t, db, "u", pol)
	if got := targets(t, run(t, db), u, "add_user_to_group"); !slices.Equal(got, []string{g}) {
		t.Errorf("targets = %v, want %s", got, g)
	}
}

func TestOwnPolicyDirectOrViaGroupCustomerManagedOnly(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p1", allow("iam:CreatePolicyVersion", "*"))
	viaGroup := managed(t, db, "team", `{"Statement":[]}`)
	awsManaged := "arn:aws:iam::aws:policy/ReadOnlyAccess"
	exec(t, db, `INSERT INTO iam_policy VALUES (?, 'ReadOnlyAccess', '{"Statement":[]}')`, awsManaged)
	managed(t, db, "unattached", `{"Statement":[]}`)
	g := group(t, db, "team", viaGroup)
	u := user(t, db, "u", pol, awsManaged)
	member(t, db, u, g)
	got := targets(t, run(t, db), u, "create_policy_version")
	slices.Sort(got)
	if want := []string{pol, viaGroup}; !slices.Equal(got, want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
}

func TestRoleTargets(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p9", allow("iam:AttachRolePolicy", "*"))
	r := role(t, db, "target")
	u := user(t, db, "u", pol)
	if got := targets(t, run(t, db), u, "attach_role_policy"); !slices.Equal(got, []string{r}) {
		t.Errorf("targets = %v, want %s", got, r)
	}
}

func TestNotActionWithWildcards(t *testing.T) {
	db := newDB(t)
	// fn4 shape: everything except iam:Create* and a few others
	pol := managed(t, db, "fn4", `{"Statement":[{"Effect":"Allow","NotAction":["iam:Create*","s3:*"],"Resource":"*"}]}`)
	u := user(t, db, "u", pol)
	s := run(t, db)
	if s.Evidence(u, "update_login_profile") == nil {
		t.Error("NotAction iam:Create* should still allow iam:UpdateLoginProfile")
	}
	if s.Evidence(u, "create_access_key") != nil || s.Evidence(u, "create_login_profile") != nil {
		t.Error("NotAction iam:Create* must exclude iam:CreateAccessKey and iam:CreateLoginProfile")
	}
}

func TestNotResource(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p", `{"Statement":[{"Effect":"Allow","Action":"iam:CreateAccessKey","NotResource":"`+acct+`user/admin"}]}`)
	u := user(t, db, "u", pol)
	user(t, db, "admin")
	bob := user(t, db, "bob")
	if got := targets(t, run(t, db), u, "create_access_key"); !slices.Equal(got, []string{bob}) {
		t.Errorf("targets = %v, want all users but admin and the caller", got)
	}
}

func TestUsernameVariable(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "self", doc("2012-10-17", "Allow", "iam:PutUserPolicy", "Resource", acct+"user/${aws:username}"))
	u := user(t, db, "u", pol)
	user(t, db, "other")
	r := role(t, db, "r", pol)
	s := run(t, db)
	if got := targets(t, s, u, "put_user_policy"); !slices.Equal(got, []string{u}) {
		t.Errorf("user targets = %v, want only itself", got)
	}
	if s.Evidence(r, "put_user_policy") != nil {
		t.Error("${aws:username} matches nothing for a role")
	}
}

func TestNoConditionCompanionFields(t *testing.T) {
	db := newDB(t)
	cond := managed(t, db, "cond", `{"Statement":[{"Effect":"Allow","Action":"iam:AttachUserPolicy","Resource":"*","Condition":{"ArnEquals":{"iam:PolicyARN":"`+acct+`policy/safe"}}}]}`)
	open := managed(t, db, "open", allow("iam:AttachGroupPolicy", "*"))
	puts := managed(t, db, "puts", `{"Statement":[{"Effect":"Allow","Action":["iam:PutUserPolicy","iam:PutGroupPolicy"],"Resource":"*"}]}`)
	g := group(t, db, "g")
	u := user(t, db, "u", cond, open, puts)
	member(t, db, u, g)
	esc := escalation(t, run(t, db), u)

	if esc["attach_user_policy_self"]["has_policy_arn_condition"] != true {
		t.Errorf("attach_user_policy_self = %v, want has_policy_arn_condition true", esc["attach_user_policy_self"])
	}
	if esc["attach_group_policy"]["has_policy_arn_condition"] != false {
		t.Errorf("attach_group_policy = %v, want has_policy_arn_condition false", esc["attach_group_policy"])
	}
	if esc["put_group_policy"]["resource_scope"] != "belonging_group" {
		t.Errorf("put_group_policy = %v, want resource_scope belonging_group", esc["put_group_policy"])
	}
	if esc["put_user_policy_self"]["present"] != true || esc["put_user_policy"]["present"] != true {
		t.Errorf("want both put_user_policy_self and put_user_policy present: %v / %v", esc["put_user_policy_self"], esc["put_user_policy"])
	}
}

var _ = context.Background

// A grant covering every group stays open when no group exists yet: it is a
// latent capability, not safety. A grant scoped to one named group does not.
func TestLatentWhenNoGroupExists(t *testing.T) {
	db := newDB(t)
	any := managed(t, db, "any", allow("iam:AddUserToGroup", "*"))
	named := managed(t, db, "named", allow("iam:AddUserToGroup", acct+"group/admins"))
	u := user(t, db, "u", any)
	v := user(t, db, "v", named)
	s := run(t, db)
	g := s.Evidence(u, "add_user_to_group")
	if len(g) != 1 || g[0].Latent == "" || len(g[0].Targets) != 0 {
		t.Fatalf("grants = %+v, want one latent grant without targets", g)
	}
	if s.Evidence(v, "add_user_to_group") != nil {
		t.Error("a grant naming one absent group is not a capability over any group")
	}
}

// Rotating your own key or console password is not escalation: the paths
// on another user's credentials must not fire on a self-only grant.
func TestOwnCredentialsAreNotEscalation(t *testing.T) {
	for action, field := range map[string]string{
		"iam:CreateAccessKey":    "create_access_key",
		"iam:CreateLoginProfile": "create_login_profile",
		"iam:UpdateLoginProfile": "update_login_profile",
	} {
		db := newDB(t)
		u := user(t, db, "alice", managed(t, db, "self", doc("2012-10-17", "Allow", action, "Resource", acct+"user/${aws:username}")))
		user(t, db, "admin")
		if g := run(t, db).Evidence(u, field); g != nil {
			t.Errorf("%s on own user: grants = %+v, want none", action, g)
		}
	}
}

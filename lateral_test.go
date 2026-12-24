package transform

import (
	"slices"
	"testing"
)

// iam-015 / iam-018: change another user's policy and create that same
// user's access key. Both actions must reach one user other than the caller.
func TestLateralToAnotherUser(t *testing.T) {
	db := newDB(t)
	both := `{"Statement":[{"Effect":"Allow","Action":["iam:AttachUserPolicy","iam:PutUserPolicy","iam:CreateAccessKey"],"Resource":"*"}]}`
	role := serviceRole(t, db, "r", trustAWS(acct+"user/emulator"))
	exec(t, db, `UPDATE iam_role SET attached_policy_arns = json_array(?) WHERE arn = ?`, managed(t, db, "both", both), role)
	victim := user(t, db, "victim")
	s := run(t, db)
	for _, f := range []string{"attach_user_policy_access_key", "put_user_policy_access_key"} {
		if got := targets(t, s, role, f); !slices.Equal(got, []string{victim}) {
			t.Errorf("%s targets = %v, want [%s]", f, got, victim)
		}
	}
}

// The two actions reaching different users is not the path.
func TestLateralNeedsSameUser(t *testing.T) {
	db := newDB(t)
	a, b := acct+"user/a", acct+"user/b"
	u := user(t, db, "u", managed(t, db, "split", `{"Statement":[
		{"Effect":"Allow","Action":"iam:AttachUserPolicy","Resource":"`+a+`"},
		{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"`+b+`"}]}`))
	user(t, db, "a")
	user(t, db, "b")
	if g := run(t, db).Evidence(u, "attach_user_policy_access_key"); g != nil {
		t.Errorf("actions on different users fired: %+v", g)
	}
}

// The caller itself is not a lateral target (privesc7 + privesc4 cover it);
// with no other user, a grant on every user stays open as latent.
func TestLateralSelfOnlyIsLatent(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u", managed(t, db, "both", `{"Statement":[{"Effect":"Allow","Action":["iam:AttachUserPolicy","iam:CreateAccessKey"],"Resource":"*"}]}`))
	exec(t, db, `DELETE FROM iam_user WHERE arn <> ?`, u)
	g := run(t, db).Evidence(u, "attach_user_policy_access_key")
	if len(g) == 0 || g[0].Latent == "" || len(g[0].Targets) != 0 {
		t.Errorf("want latent with no targets, got %+v", g)
	}
}

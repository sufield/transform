package iam

import (
	"context"
	"database/sql"
	"slices"
	"testing"
)

func setBoundary(t *testing.T, db *sql.DB, table, arn, boundaryARN string) {
	exec(t, db, `UPDATE `+table+` SET permissions_boundary_arn = ? WHERE arn = ?`, boundaryARN, arn)
}

// fp1/fp2: an explicit Deny beats any Allow, in the same or another policy.
func TestDenyBlocks(t *testing.T) {
	db := newDB(t)
	same := user(t, db, "same", managed(t, db, "fp1", `{"Statement":[
		{"Effect":"Allow","Action":"iam:*","Resource":"*"},
		{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`))
	multi := user(t, db, "multi", managed(t, db, "allowall", allow("*", "*")), managed(t, db, "denyall", `{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`))
	s := run(t, db)
	for _, u := range []string{same, multi} {
		if f := s.Fields(u); len(f) != 0 {
			t.Errorf("%s: denied, yet open: %v", u, f)
		}
		if s.Admin(u) {
			t.Errorf("%s: Deny * means not admin", u)
		}
	}
}

// A Deny that reaches only some targets removes just those.
func TestDenyNarrowsTargets(t *testing.T) {
	db := newDB(t)
	admin := acct + "user/admin"
	u := user(t, db, "u", managed(t, db, "keys", `{"Statement":[
		{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"},
		{"Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"`+admin+`"}]}`))
	strong(t, db, user(t, db, "admin"))
	bob := strong(t, db, user(t, db, "bob"))
	if got := targets(t, run(t, db), u, "create_access_key"); !slices.Equal(got, []string{bob}) {
		t.Errorf("targets = %v, want all but admin and the caller", got)
	}
}

// A Deny whose condition the snapshot cannot settle does not block: the
// finding stays and lists the key.
func TestConditionalDenyKeepsFinding(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u", managed(t, db, "p", `{"Statement":[
		{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"},
		{"Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"false"}}}]}`))
	strong(t, db, user(t, db, "victim"))
	g := run(t, db).Evidence(u, "create_access_key")
	if len(g) != 1 || !slices.Contains(g[0].UndecidedConditions, "Deny Bool:aws:MultiFactorAuthPresent") {
		t.Fatalf("grants = %+v, want the finding with the Deny's key listed", g)
	}
}

// fp5/fn3: aws:TokenIssueTime is decided against the capture time.
func TestTokenIssueTimeDecided(t *testing.T) {
	db := newDB(t) // captured_at 2026-12-23
	cond := func(op string) string {
		return `{"Statement":[{"Effect":"Allow","Action":"iam:CreatePolicyVersion","Resource":"*","Condition":{"` + op + `":{"aws:TokenIssueTime":"2020-01-01T00:00:01Z"}}}]}`
	}
	fp5 := managed(t, db, "fp5", cond("DateLessThan"))
	fn3 := managed(t, db, "fn3", cond("DateGreaterThan"))
	never := user(t, db, "never", fp5)
	always := user(t, db, "always", fn3)
	s := run(t, db)
	if s.Evidence(never, "create_policy_version") != nil {
		t.Error("DateLessThan 2020 can never hold, yet the path is open")
	}
	g := s.Evidence(always, "create_policy_version")
	if len(g) == 0 || len(g[0].UndecidedConditions) != 0 {
		t.Errorf("DateGreaterThan 2020 always holds: want open with nothing undecided, got %+v", g)
	}
}

// privesc-sre-user: permissions of the user's groups count.
func TestGroupPoliciesApplyToMembers(t *testing.T) {
	db := newDB(t)
	g := group(t, db, "sre", managed(t, db, "keys", allow("iam:CreateAccessKey", "*")))
	exec(t, db, `UPDATE iam_group SET inline_policies = ? WHERE arn = ?`,
		`[{"PolicyName":"logins","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"iam:UpdateLoginProfile","Resource":"*"}]}}]`, g)
	u := user(t, db, "u")
	member(t, db, u, g)
	strong(t, db, user(t, db, "victim"))
	s := run(t, db)
	if s.Evidence(u, "create_access_key") == nil || s.Evidence(u, "update_login_profile") == nil {
		t.Errorf("group grants not applied: %v", s.Fields(u))
	}
}

// Boundary fixtures 1 and 2: a boundary that omits the action blocks the
// identity grant; one that includes it does not.
func TestBoundaryLimitsIdentityGrants(t *testing.T) {
	db := newDB(t)
	keys := managed(t, db, "keys", allow("iam:CreateAccessKey", "*"))
	s3 := managed(t, db, "s3only", allow("s3:GetObject", "*"))
	iam := managed(t, db, "iamkeys", allow("iam:CreateAccessKey", "*"))
	blocked := user(t, db, "blocked", keys)
	allowed := user(t, db, "allowed", keys)
	setBoundary(t, db, "iam_user", blocked, s3)
	setBoundary(t, db, "iam_user", allowed, iam)
	strong(t, db, user(t, db, "victim"))
	s := run(t, db)
	if s.Evidence(blocked, "create_access_key") != nil {
		t.Error("boundary without iam:CreateAccessKey must block")
	}
	if s.Evidence(allowed, "create_access_key") == nil {
		t.Error("boundary with iam:CreateAccessKey must not block")
	}
}

// Boundary fixtures 3 and 4: a boundary that omits sts:AssumeRole does not
// block a user named by ARN in a trust policy, but does block a role.
func TestBoundaryAndTrustOnlyAssumption(t *testing.T) {
	db := newDB(t)
	s3 := managed(t, db, "s3only", allow("s3:GetObject", "*"))
	u := user(t, db, "u")
	start := serviceRole(t, db, "start", trustAWS(acct+"user/emulator"))
	setBoundary(t, db, "iam_user", u, s3)
	setBoundary(t, db, "iam_role", start, s3)
	strong(t, db, serviceRole(t, db, "foruser", trustAWS(u)))
	strong(t, db, serviceRole(t, db, "forrole", trustAWS(start)))
	s := run(t, db)
	if s.Evidence(u, "assume_role") == nil {
		t.Error("a user named by ARN is not blocked by a boundary that omits sts:AssumeRole")
	}
	if s.Evidence(start, "assume_role") != nil {
		t.Error("a role named by ARN is blocked by a boundary that omits sts:AssumeRole")
	}
}

// Already-admin principals are listed as such, not as escalation findings.
func TestAdminListedNotEscalating(t *testing.T) {
	db := newDB(t)
	admin := user(t, db, "admin", managed(t, db, "all", allow("*", "*")))
	notAll := user(t, db, "fn4", managed(t, db, "fn4", `{"Statement":[{"Effect":"Allow","NotAction":["iam:Update*","iam:Create*","iam:Attach*"],"Resource":"*"}]}`))
	s := run(t, db)
	if !s.Admin(admin) || len(s.Fields(admin)) != 0 {
		t.Errorf("admin: Admin=%v fields=%v, want admin with no escalation fields", s.Admin(admin), s.Fields(admin))
	}
	if s.Admin(notAll) || s.Evidence(notAll, "put_user_policy_self") == nil {
		t.Errorf("fn4 is not admin but escalates: Admin=%v fields=%v", s.Admin(notAll), s.Fields(notAll))
	}
	// every path is present on the asset, decided closed, so none is omitted
	paths, _ := Paths()
	esc := escalation(t, s, admin)
	if len(esc) != len(Fields(paths)) {
		t.Errorf("admin has %d escalation fields, want all %d", len(esc), len(Fields(paths)))
	}
	for f, v := range esc {
		if v["present"] != false {
			t.Errorf("admin %s = %v, want present false", f, v)
		}
	}
}

func TestBoundaryMissingFromSnapshotIsAnError(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u")
	setBoundary(t, db, "iam_user", u, acct+"policy/absent")
	if _, err := Transform(context.Background(), db, Options{}); err == nil {
		t.Fatal("want an error: the boundary decides what is allowed")
	}
}

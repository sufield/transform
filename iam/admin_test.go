package iam

import (
	"database/sql"
	"slices"
	"testing"
)

const (
	mfaDeny  = `{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}`
	mfaOwn   = `{"Effect":"Deny","NotAction":["iam:ListMFADevices","iam:EnableMFADevice","sts:GetSessionToken"],"Resource":"*","Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}`
	allowAll = `{"Effect":"Allow","Action":"*","Resource":"*"}`
	onlyMFA  = `"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}`
	// https://docs.aws.amazon.com/aws-managed-policy/latest/reference/PowerUserAccess.html
	powerUser = `{"Effect":"Allow","NotAction":["iam:*","organizations:*","account:*"],"Resource":"*"},
		{"Effect":"Allow","Action":["account:GetAccountInformation","account:GetGovCloudAccountInformation","account:GetPrimaryEmail","account:ListRegions","iam:CreateServiceLinkedRole","iam:DeleteServiceLinkedRole","iam:ListRoles","organizations:DescribeEffectivePolicy","organizations:DescribeOrganization"],"Resource":"*"}`
)

func but(excluded string) string {
	return `{"Effect":"Allow","NotAction":` + excluded + `,"Resource":"*"}`
}

func deny(what string) string { return `{"Effect":"Deny",` + what + `}` }

// has_admin_access is true, false or, when the snapshot can't tell, left out.
func TestAdminAccess(t *testing.T) {
	for _, c := range []struct {
		name, want string
		statements string
		boundary   string // its statements
		role       string // wanted for the role, if not the same
	}{
		{name: "*", want: "true", statements: allowAll},
		{name: "*:*", want: "true", statements: `{"Effect":"Allow","Action":"*:*","Resource":"*"}`},
		{name: "every action, on some resources", want: "false", statements: `{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::b/*"}`},
		{name: "only IAM", want: "false", statements: `{"Effect":"Allow","Action":"iam:*","Resource":"*"}`},
		{name: "nothing", want: "false", statements: `{"Effect":"Allow","Action":[],"Resource":"*"}`},

		{name: "Deny of one S3 action", want: "true", statements: allowAll + `,` + deny(`"Action":"s3:GetBucketPolicy","Resource":"*"`)},
		{name: "Deny of everything in one bucket", want: "true", statements: allowAll + `,` + deny(`"Action":"*","Resource":"arn:aws:s3:::b/*"`)},
		{name: "Deny of everything", want: "false", statements: allowAll + `,` + deny(`"Action":"*","Resource":"*"`)},
		{name: "Deny of *:*", want: "false", statements: allowAll + `,` + deny(`"Action":"*:*","Resource":"*"`)},
		{name: "Deny of IAM", want: "false", statements: allowAll + `,` + deny(`"Action":"iam:*","Resource":"*"`)},
		{name: "Deny of all but one STS action", want: "false", statements: allowAll + `,` + deny(`"NotAction":"sts:GetSessionToken","Resource":"*"`)},
		{name: "Deny of all but IAM", want: "true", statements: allowAll + `,` + deny(`"NotAction":"iam:*","Resource":"*"`)},
		{name: "Deny of one IAM action that matters", want: "absent", statements: allowAll + `,` + deny(`"Action":"iam:PassRole","Resource":"*"`)},
		{name: "Deny of reading IAM", want: "true", statements: allowAll + `,` + deny(`"Action":"iam:Get*","Resource":"*"`)},
		{name: "Deny of IAM on one role", want: "absent", statements: allowAll + `,` + deny(`"Action":"iam:*","Resource":"arn:aws:iam::000000000000:role/audit"`)},
		{name: "Deny of IAM on itself by name, which a role has no variable for", want: "absent", role: "true", statements: allowAll + `,` + deny(`"Action":"iam:*","Resource":"arn:aws:iam::*:user/${aws:username}"`)},
		{name: "Deny of IAM by a tag", want: "absent", statements: allowAll + `,` + deny(`"Action":"iam:*","Resource":"arn:aws:iam::*:role/${aws:PrincipalTag/team}"`)},
		{name: "Deny of IAM on all but one role", want: "absent", statements: allowAll + `,` + deny(`"Action":"iam:*","NotResource":"arn:aws:iam::000000000000:role/app"`)},
		{name: "Deny on nothing", want: "true", statements: allowAll + `,` + deny(`"Action":"*","Resource":[]`)},

		{name: "Deny without MFA", want: "true", statements: allowAll + `,` + mfaDeny},
		{name: "Deny without MFA, but to set it up", want: "true", statements: allowAll + `,` + mfaOwn},
		{name: "Deny that holds by now", want: "false", statements: allowAll + `,` + deny(`"Action":"*","Resource":"*","Condition":{"DateGreaterThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"}}`)},
		{name: "Deny that no longer holds", want: "true", statements: allowAll + `,` + deny(`"Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"}}`)},

		{name: "* only with MFA", want: "absent", statements: `{"Effect":"Allow","Action":"*","Resource":"*",` + onlyMFA + `}`},
		{name: "* only with MFA, and Deny of IAM", want: "false", statements: `{"Effect":"Allow","Action":"*","Resource":"*",` + onlyMFA + `},` + deny(`"Action":"iam:*","Resource":"*"`)},
		{name: "* only with MFA, and * without", want: "true", statements: `{"Effect":"Allow","Action":"*","Resource":"*",` + onlyMFA + `},` + allowAll},
		{name: "* until 2020", want: "false", statements: `{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"}}}`},

		{name: "NotAction S3", want: "true", statements: but(`"s3:*"`)},
		{name: "NotAction STS and organizations", want: "true", statements: but(`["sts:*","organizations:*"]`)},
		{name: "NotAction reading IAM", want: "true", statements: but(`"iam:Get*"`)},
		{name: "NotAction IAM", want: "false", statements: but(`"IAM:*"`)},
		{name: "NotAction one IAM action that matters", want: "absent", statements: but(`"iam:PassRole"`)},
		{name: "NotAction some IAM", want: "absent", statements: but(`["iam:Update*","iam:Create*","iam:Attach*"]`)},
		{name: "NotAction IAM, and IAM", want: "true", statements: but(`"iam:*"`) + `,{"Effect":"Allow","Action":"iam:*","Resource":"*"}`},
		{name: "NotAction IAM, and IAM only with MFA", want: "absent", statements: but(`"iam:*"`) + `,{"Effect":"Allow","Action":"iam:*","Resource":"*",` + onlyMFA + `}`},
		{name: "NotAction S3 only with MFA", want: "absent", statements: `{"Effect":"Allow","NotAction":"s3:*","Resource":"*",` + onlyMFA + `}`},
		{name: "NotAction S3, and Deny of IAM", want: "false", statements: but(`"s3:*"`) + `,` + deny(`"Action":"iam:*","Resource":"*"`)},
		{name: "PowerUserAccess", want: "false", statements: powerUser},

		{name: "boundary of *", want: "true", statements: allowAll, boundary: allowAll},
		{name: "boundary of S3", want: "false", statements: allowAll, boundary: `{"Effect":"Allow","Action":"s3:*","Resource":"*"}`},
		{name: "boundary of PowerUserAccess", want: "false", statements: allowAll, boundary: powerUser},
		{name: "boundary of * only with MFA", want: "absent", statements: allowAll, boundary: `{"Effect":"Allow","Action":"*","Resource":"*",` + onlyMFA + `}`},
		{name: "boundary with a Deny of IAM", want: "false", statements: allowAll, boundary: allowAll + `,` + deny(`"Action":"iam:*","Resource":"*"`)},
		{name: "boundary with a Deny of S3", want: "true", statements: allowAll, boundary: allowAll + `,` + deny(`"Action":"s3:*","Resource":"*"`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			doc := func(statements string) string { return `{"Version":"2012-10-17","Statement":[` + statements + `]}` }
			pol := managed(t, db, "p", doc(c.statements))
			who := []string{user(t, db, "u", pol), adminRole(t, db, pol)}
			if c.boundary != "" {
				limit := managed(t, db, "limit", doc(c.boundary))
				setBoundary(t, db, "iam_user", who[0], limit)
				setBoundary(t, db, "iam_role", who[1], limit)
			}
			s := run(t, db)
			for i, arn := range who {
				want := c.want
				if i == 1 && c.role != "" {
					want = c.role
				}
				if got := adminAccess(t, s, arn); got != want {
					t.Errorf("%s: has_admin_access is %s, want %s", arn, got, want)
				}
				if s.Admin(arn) != (want == "true") || slices.Contains(s.Admins(), arn) != (want == "true") {
					t.Errorf("%s: Admin says %v", arn, s.Admin(arn))
				}
			}
		})
	}
}

func adminRole(t *testing.T, db *sql.DB, attached string) string {
	arn := serviceRole(t, db, "r", trustAWS("*"))
	exec(t, db, `UPDATE iam_role SET attached_policy_arns = json_array(?) WHERE arn = ?`, attached, arn)
	return arn
}

func adminAccess(t *testing.T, s *Snapshot, arn string) string {
	t.Helper()
	for _, a := range s.assets {
		if a.ID == arn {
			switch v, ok := a.Properties["identity"].(map[string]any)["policies"].(map[string]any)["has_admin_access"]; {
			case !ok:
				return "absent"
			case v == true:
				return "true"
			case v == false:
				return "false"
			}
		}
	}
	t.Fatalf("no has_admin_access to read for %s", arn)
	return ""
}

// Only who has no limit at all has every path closed: a role has no control
// that reports has_admin_access by itself, so its paths have to stay.
func TestAdminPaths(t *testing.T) {
	for _, c := range []struct {
		name, statements string
		closed           bool
	}{
		{"*", allowAll, true},
		{"*:*", `{"Effect":"Allow","Action":"*:*","Resource":"*"}`, true},
		{"* and a Deny on nothing", allowAll + `,` + deny(`"Action":"*","Resource":[]`), true},
		{"* but one S3 action", allowAll + `,` + deny(`"Action":"s3:GetBucketPolicy","Resource":"*"`), false},
		{"* but without MFA", allowAll + `,` + mfaDeny, false},
		{"NotAction S3", but(`"s3:*"`), false},
	} {
		db := newDB(t)
		pol := managed(t, db, "p", `{"Statement":[`+c.statements+`]}`)
		r := adminRole(t, db, pol)
		caller := user(t, db, "caller", managed(t, db, "assume", allow("sts:AssumeRole", "*")))
		s := run(t, db)
		if !s.Admin(r) {
			t.Errorf("%s: not an admin", c.name)
		}
		if closed := len(s.Fields(r)) == 0; closed != c.closed {
			t.Errorf("%s: every path closed is %v, want %v", c.name, closed, c.closed)
		}
		if got := escalation(t, s, caller)["assume_role"]["reaches"]; got != "admin" {
			t.Errorf("%s: who can assume it reaches %v, want admin", c.name, got)
		}
	}
}

// A Deny in the boundary limits too: it is neither an admin nor without paths.
func TestBoundaryDenyKeepsPaths(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u", managed(t, db, "p", allow("*", "*")))
	setBoundary(t, db, "iam_user", u, managed(t, db, "limit", `{"Statement":[`+allowAll+`,`+deny(`"Action":"iam:Attach*","Resource":"*"`)+`]}`))
	if s := run(t, db); adminAccess(t, s, u) != "absent" || s.Evidence(u, "put_user_policy_self") == nil {
		t.Errorf("has_admin_access %s, open paths %v", adminAccess(t, s, u), s.Fields(u))
	}
}

package iam

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// busyAccount has 200 users, 300 roles, 20 groups and 50 policies. A third of the
// users can change others, each in its own way, so everyone leads to nearly all.
func busyAccount(t *testing.T, seed int) *sql.DB {
	db := newDB(t)
	exec(t, db, "BEGIN")
	var policies []string
	for _, doc := range []string{
		statement1("s3:GetObject", "s3:ListBucket"),
		statement1("logs:*", "ec2:Describe*"),
		statement1("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
		statement1("iam:CreateAccessKey", "iam:AddUserToGroup"),
		statement1("iam:CreateRole", "iam:AttachRolePolicy", "iam:PassRole"),
		policyDoc("", cannot("iam:*", "*")),
		statement1("iam:*"),
		allow("iam:AttachRolePolicy", acct+"role/app-*"),
		allow("iam:CreateRole", acct+"role/team/*"),
		statement1("iam:DetachUserPolicy", "iam:CreateUser", "iam:CreateGroup"),
	} {
		policies = append(policies, managed(t, db, fmt.Sprint("m", len(policies)), doc))
	}
	for i := range 40 {
		policies = append(policies, managed(t, db, fmt.Sprint("m", len(policies)), allow("s3:*", fmt.Sprintf("arn:aws:s3:::b%d/*", i))))
	}
	some := func(i int) (out []string) {
		for k, p := range policies {
			if (i*7+k*13+seed)%23 == 0 || k >= 10 && (i+k)%17 == 0 {
				out = append(out, p)
			}
		}
		return out
	}
	var groups []string
	for i := range 20 {
		groups = append(groups, group(t, db, fmt.Sprint("g", i), some(i+1000)...))
	}
	for i := range 200 {
		u := user(t, db, fmt.Sprint("u", i), some(i)...)
		member(t, db, u, groups[i%len(groups)])
		if i%9 == 0 {
			setBoundary(t, db, "iam_user", u, policies[6])
		}
	}
	for i := range 300 {
		trust := trusts([]string{`"lambda.amazonaws.com"`, `"ec2.amazonaws.com"`, `"ecs-tasks.amazonaws.com"`}[i%3])
		if i%5 == 0 {
			trust = trustAWS(acct + "root")
		}
		if i%7 == 0 {
			trust = trustAWS(acct + fmt.Sprint("user/u", i%200))
		}
		r := role(t, db, fmt.Sprint("app-", i), some(i+500)...)
		exec(t, db, `UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, trust, r)
	}
	exec(t, db, "COMMIT")
	return db
}

// unsettledFields lists the fields of all assets that the evidence says weren't worked
// out fully.
func unsettledFields(s *Snapshot) (out []string) {
	for asset, fields := range s.evidence {
		for field, grants := range fields {
			if slices.ContainsFunc(grants, func(g Grant) bool { return strings.Contains(g.Latent, notWorkedOut) }) {
				out = append(out, asset+" "+field)
			}
		}
	}
	slices.Sort(out)
	return out
}

func transformed(t *testing.T, db *sql.DB, steps int) *Snapshot {
	t.Helper()
	s, err := Transform(context.Background(), db, Options{steps: steps})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Three of these took over 100 s once. Each has to end in a few, on a slow computer
// too, and without reaching the bound.
func TestBusyAccount(t *testing.T) {
	db := busyAccount(t, 0)
	at := time.Now()
	s := transformed(t, db, 0)
	took := time.Since(at)
	t.Logf("%v, %d steps", took, maxSteps-s.left)
	if took > 15*time.Second {
		t.Errorf("took %v", took)
	}
	if left := unsettledFields(s); left != nil {
		t.Errorf("%d fields reached the bound", len(left))
	}
}

// Above the bound a path is open and says so. None is closed that is open
// without a bound, and the same bound gives the same answer again.
func TestBound(t *testing.T) {
	db := busyAccount(t, 0)
	exact := transformed(t, db, 0)
	for _, steps := range []int{1, 1_000_000, 10_000_000} {
		t.Run(fmt.Sprint(steps), func(t *testing.T) {
			t.Parallel()
			s := transformed(t, db, steps)
			if s.left < -steps/10-100_000 {
				t.Errorf("%d steps left", s.left)
			}
			for asset, fields := range exact.evidence {
				for field := range fields {
					if len(s.Evidence(asset, field)) == 0 {
						t.Errorf("%s %s is closed", asset, field)
					}
				}
			}
			left := unsettledFields(s)
			if len(left) == 0 {
				t.Error("nothing reached the bound")
			}
			if again := unsettledFields(transformed(t, db, steps)); !slices.Equal(left, again) {
				t.Errorf("%d fields reached the bound, then %d", len(left), len(again))
			}
			// Without an Allow for it a path stays closed: that takes no search.
			for asset := range s.evidence {
				if fields := s.Fields(asset); slices.Contains(fields, "send_ssh_public_key") {
					t.Errorf("%s: %q", asset, fields)
				}
			}
			if err := CheckOutput(context.Background(), db, readAll(t, s), nil); err != nil {
				t.Error(err)
			}
		})
	}
}

// What is surely closed without a search stays closed; a block that leaves a
// resource free doesn't close anything.
func TestAnywhere(t *testing.T) {
	const act = "iam:CreateAccessKey"
	doc := func(stmts ...string) document {
		d, bad := parseDocument("test", policyDoc("", stmts...), false)
		if bad != nil {
			t.Fatal(bad)
		}
		return d
	}
	for _, c := range []struct {
		name     string
		policy   []string
		boundary string
		open     bool
	}{
		{"allowed", []string{can(act, "*")}, "", true},
		{"allowed on one user", []string{can(act, acct+"user/x")}, "", true},
		{"no Allow", []string{can("iam:CreateUser", "*")}, "", false},
		{"denied", []string{can(act, "*"), cannot("iam:*", "*")}, "", false},
		{"denied on one user", []string{can(act, "*"), cannot(act, acct+"user/x")}, "", true},
		{"denied but for one user", []string{can(act, "*"), `{"Effect":"Deny","Action":"iam:*","NotResource":"` + acct + `user/x"}`}, "", true},
		{"denied with a Condition", []string{can(act, "*"), strings.TrimSuffix(cannot(act, "*"), "}") + `,"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"false"}}}`}, "", true},
		{"the boundary allows it on one user", []string{can(act, "*")}, can(act, acct+"user/x"), true},
		{"the boundary lacks it", []string{can(act, "*")}, can("s3:*", "*"), false},
	} {
		p := principal{arn: acct + "user/u", kind: "user", policies: []policy{{Doc: doc(c.policy...)}}}
		if c.boundary != "" {
			b := doc(c.boundary)
			p.boundary = &b
		}
		if got := anywhere(p, []string{act}, clock{}) != nil; got != c.open {
			t.Errorf("%s: open is %t", c.name, got)
		}
	}
}

package iam

import (
	"slices"
	"strings"
	"testing"
)

const (
	linkedRole = "role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport"
	centerRole = "role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Admin_0123456789abcdef"
)

// AWS refuses each change of a service-linked role and of a role of IAM Identity
// Center. An own role with a path that looks like theirs isn't protected.
func TestProtectedRolesAreNoTargets(t *testing.T) {
	for _, name := range []string{linkedRole, centerRole, "role/service-role/own", "role/my/aws-service-role/own"} {
		db := newDB(t)
		u := user(t, db, "u", managed(t, db, "p", statement1("iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy", "iam:PutRolePolicy")))
		r := strong(t, db, role(t, db, strings.TrimPrefix(name, "role/")))
		var want []string
		if strings.HasSuffix(name, "/own") {
			want = []string{r}
		}
		s := run(t, db)
		for _, field := range []string{"update_trust_policy", "attach_role_policy", "put_role_policy"} {
			if got := s.Evidence(u, field); !slices.Equal(targetSet(got), want) || (got != nil) != (want != nil) {
				t.Errorf("%s: %s: %+v, want %q", name, field, got, want)
			}
		}
	}
}

// Nor can they be raised, or lose what blocks them. A policy of the account that
// such a role uses can change all the same.
func TestProtectedRolesStayAsTheyAre(t *testing.T) {
	const pol = acct + "policy/his"
	for _, c := range []struct {
		action, resource string
		open             bool // for a protected role; for another one, always
	}{
		{"iam:AttachRolePolicy", "*", false},
		{"iam:PutRolePolicy", "*", false},
		{"iam:DetachRolePolicy", "*", false},
		{"iam:DeleteRolePermissionsBoundary", "*", false},
		{"iam:PutRolePermissionsBoundary", "*", false},
		{"iam:CreatePolicyVersion", pol, true},
	} {
		for _, name := range []string{linkedRole, centerRole, "role/own"} {
			db := newDB(t)
			u := user(t, db, "u", managed(t, db, "p", statement1("sts:AssumeRole")), managed(t, db, "may", allow(c.action, c.resource)))
			his := []string{managed(t, db, "his", allow("sts:AssumeRole", "arn:x"))}
			switch {
			case strings.Contains(c.action, "Boundary"):
				his = append(his, managed(t, db, "read", readObjects))
			case strings.Contains(c.action, "Detach"):
				his = append(his, managed(t, db, "read", readObjects), managed(t, db, "deny", denyAll))
			}
			r := role(t, db, strings.TrimPrefix(name, "role/"), his...)
			exec(t, db, `UPDATE iam_role SET assume_role_policy = ?`, trustAWS(acct+"root"))
			if strings.Contains(c.action, "Boundary") {
				setBoundary(t, db, "iam_role", r, managed(t, db, "b", allow("sts:*", "*")))
			}
			if got := run(t, db).Evidence(u, "assume_role") != nil; got != (c.open || name == "role/own") {
				t.Errorf("%s on %s: open %v", c.action, name, got)
			}
		}
	}
}

package iam

import (
	"slices"
	"testing"
)

func trustAWS(principal string) string {
	return `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + principal + `"}}]}`
}

// A trust policy naming a principal of the same account is enough on its
// own: no identity grant needed. A role cannot "escalate" into itself.
func TestTrustNamingPrincipalIsEnough(t *testing.T) {
	db := newDB(t)
	start := serviceRole(t, db, "start", trustAWS(acct+"user/someone"))
	next := strong(t, db, serviceRole(t, db, "next", trustAWS(start)))
	s := run(t, db)
	if got := targets(t, s, start, "assume_role"); !slices.Equal(got, []string{next}) {
		t.Errorf("start targets = %v, want %s", got, next)
	}
	if s.Evidence(next, "assume_role") != nil {
		t.Error("next can assume nothing")
	}
	g := s.Evidence(start, "assume_role")
	if len(g) != 1 || g[0].Policy != "trust:"+next {
		t.Errorf("grant = %+v, want it to name next's trust policy", g)
	}
}

// :root (or the bare account ID) delegates to the account: the caller also
// needs an identity grant for sts:AssumeRole.
func TestTrustNamingRootNeedsIdentityGrant(t *testing.T) {
	for _, p := range []string{acct + "root", "000000000000"} {
		db := newDB(t)
		r := strong(t, db, serviceRole(t, db, "r", trustAWS(p)))
		bare := user(t, db, "bare")
		granted := user(t, db, "granted", managed(t, db, "assume", allow("sts:AssumeRole", r)))
		s := run(t, db)
		if s.Evidence(bare, "assume_role") != nil {
			t.Errorf("%s: no identity grant, yet assume_role is open", p)
		}
		// two grants explain it: the trust policy and the identity policy
		g := s.Evidence(granted, "assume_role")
		if got := slices.Compact(targets(t, s, granted, "assume_role")); len(g) != 2 || !slices.Equal(got, []string{r}) {
			t.Errorf("%s: grants = %+v, want trust and identity grants reaching %s", p, g, r)
		}
	}
}

// An explicit Deny blocks, in the trust policy or the identity policy,
// trust-only assumption included.
func TestExplicitDenyBlocksAssumeRole(t *testing.T) {
	db := newDB(t)
	u := acct + "user/u"
	trustDeny := strong(t, db, serviceRole(t, db, "trustdeny", `{"Statement":[
		{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+u+`"}},
		{"Effect":"Deny","Action":"sts:AssumeRole","Principal":{"AWS":"*"}}]}`))
	idDeny := strong(t, db, serviceRole(t, db, "iddeny", trustAWS(u)))
	open := strong(t, db, serviceRole(t, db, "open", trustAWS(u)))
	user(t, db, "u", managed(t, db, "deny", `{"Statement":[{"Effect":"Deny","Action":"sts:*","Resource":"`+idDeny+`"}]}`))
	got := targets(t, run(t, db), u, "assume_role")
	if !slices.Equal(got, []string{open}) {
		t.Errorf("targets = %v, want only %s (not %s or %s)", got, open, trustDeny, idDeny)
	}
}

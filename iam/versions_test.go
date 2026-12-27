package iam

import (
	"database/sql"
	"slices"
	"testing"
)

const setDefault = `{"Statement":[{"Effect":"Allow","Action":"iam:SetDefaultPolicyVersion","Resource":"*"}]}`

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

func addVersion(t *testing.T, db execer, policy, id string, isDefault bool, doc string) {
	t.Helper()
	d := 0
	if isDefault {
		d = 1
	}
	if _, err := db.Exec(`INSERT INTO iam_policy_version VALUES (?, ?, ?, ?)`, policy, id, d, doc); err != nil {
		t.Fatal(err)
	}
}

// privesc2: SetDefaultPolicyVersion on an attached customer policy whose
// non-default version grants more than the default one.
func TestSetDefaultToBroaderVersion(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p2", setDefault)
	addVersion(t, db, pol, "v1", true, setDefault)
	addVersion(t, db, pol, "v2", false, allow("*", "*"))
	u := user(t, db, "u", pol)
	g := run(t, db).Evidence(u, "create_policy_version")
	if len(g) == 0 || g[0].Action != "iam:SetDefaultPolicyVersion" || !slices.Equal(g[0].Targets, []string{pol}) {
		t.Fatalf("want privesc2 through %s, got %+v", pol, g)
	}
}

// Only one version, or an older one that grants less: nothing to switch to.
func TestSetDefaultWithoutBroaderVersion(t *testing.T) {
	db := newDB(t)
	single := managed(t, db, "single", setDefault)
	addVersion(t, db, single, "v1", true, setDefault)
	narrow := managed(t, db, "narrow", `{"Statement":[{"Effect":"Allow","Action":["iam:SetDefaultPolicyVersion","iam:Get*"],"Resource":"*"}]}`)
	addVersion(t, db, narrow, "v1", true, `{"Statement":[{"Effect":"Allow","Action":["iam:SetDefaultPolicyVersion","iam:Get*"],"Resource":"*"}]}`)
	addVersion(t, db, narrow, "v2", false, `{"Statement":[{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}]}`)
	a := user(t, db, "a", single)
	b := user(t, db, "b", narrow)
	s := run(t, db)
	for _, u := range []string{a, b} {
		if g := s.Evidence(u, "create_policy_version"); g != nil {
			t.Errorf("%s: fired with no broader version: %+v", u, g)
		}
	}
}

func TestBroader(t *testing.T) {
	doc := func(s string) document {
		d, faults := parseDocument("p", s, false)
		if faults != nil {
			t.Fatal(faults)
		}
		return d
	}
	cases := []struct {
		def, other string
		want       bool
	}{
		{allow("iam:GetUser", "*"), allow("*", "*"), true},
		{allow("iam:*", "*"), allow("iam:GetUser", "*"), false},
		{allow("iam:CreateUser", "*"), allow("iam:*", "*"), true},
		{allow("*", "*"), `{"Statement":[{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}]}`, false},
		{allow("iam:GetUser", "*"), `{"Statement":[{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}]}`, true},
		{allow("iam:GetUser", "*"), `{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`, false},
	}
	for _, c := range cases {
		if got := broader(doc(c.other), doc(c.def)); got != c.want {
			t.Errorf("broader(%s over %s) = %v, want %v", c.other, c.def, got, c.want)
		}
	}
}

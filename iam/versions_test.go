package iam

import (
	"database/sql"
	"slices"
	"strings"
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

// policyDoc is a policy with these statements; no version leaves Version out.
func policyDoc(version string, statements ...string) string {
	if version != "" {
		version = `"Version":"` + version + `",`
	}
	return `{` + version + `"Statement":[` + strings.Join(statements, ",") + `]}`
}

// Switching from narrow to wide opens the path, and from wide to narrow does
// not. When either could give more, or it can't be decided, both do; when they
// are the same policy, neither does.
func TestBroaderVersion(t *testing.T) {
	const (
		v2012  = "2012-10-17"
		all    = `{"Effect":"Allow","Action":"*","Resource":"*"}`
		bucket = `"arn:aws:s3:::b"`
		self   = `"arn:aws:iam::000000000000:user/${aws:username}"`
		tag    = `"arn:aws:s3:::x-${aws:PrincipalTag/team}"`
		mfa    = `"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}`
	)
	allow := func(rest string) string { return `{"Effect":"Allow",` + rest + `}` }
	deny := func(rest string) string { return `{"Effect":"Deny",` + rest + `}` }
	on := func(effect func(string) string, resource string) string {
		return effect(`"Action":"*","Resource":` + resource)
	}
	one := func(statements ...string) string { return policyDoc(v2012, statements...) }
	for _, c := range []struct {
		name, narrow, wide string
		toWide, toNarrow   bool // the path is open when the other one is the default
		role               bool // the caller has no user name
	}{
		{"one bucket, everything", one(on(allow, bucket)), one(all), true, false, false},
		{"only one has a Deny", one(all, deny(`"Action":"s3:*","Resource":"*"`)), one(all), true, false, false},
		{"only one has a Condition", one(allow(`"Action":"*","Resource":"*",` + mfa)), one(all), true, false, false},
		{"another order", one(allow(`"Action":["s3:Get*","iam:Get?ser"],"Resource":["arn:aws:s3:::b",`+tag+`]`), deny(`"Action":"iam:*","Resource":"*","Condition":{"StringEquals":{"aws:a":["1","2"],"aws:b":"3"}}`)),
			one(deny(`"Resource":["*"],"Action":["iam:*"],"Condition":{"StringEquals":{"aws:b":["3"],"aws:a":["2","1"]}}`), allow(`"Resource":[`+tag+`,"arn:aws:s3:::b"],"Action":["iam:get?ser","s3:Get*"]`)), false, false, false},
		{"NotAction and NotResource in another order", one(allow(`"NotAction":["s3:*","iam:*"],"NotResource":["a",` + tag + `]`)), one(allow(`"NotAction":["iam:*","s3:*"],"NotResource":[` + tag + `,"a"]`)), false, false, false},
		{"an Allow without Version", policyDoc("", on(allow, self)), one(on(allow, self)), true, false, false},
		{"a Deny without Version", one(all, on(deny, self)), policyDoc("", all, on(deny, self)), true, false, false},
		{"Version changes nothing without a variable", policyDoc("", all), one(all), false, false, false},
		{"a user name for a role", policyDoc("", on(allow, self)), one(on(allow, self)), false, false, true},
		{"a Deny on a user name for a role", one(all), one(all, on(deny, self)), false, false, true},
		{"the user name, written out", one(on(allow, `"arn:aws:iam::000000000000:user/u"`)), one(on(allow, self)), false, false, false},

		{"more actions", one(allow(`"Action":"iam:Get*","Resource":"*"`)), one(allow(`"Action":["iam:*"],"Resource":"*"`)), true, false, false},
		{"? is one character, * is any", one(allow(`"Action":"iam:Get?","Resource":"*"`)), one(allow(`"Action":"iam:Get*","Resource":"*"`)), true, false, false},
		{"a new Allow", one(on(allow, bucket)), one(on(allow, bucket), allow(`"Action":"iam:GetUser","Resource":"*"`)), true, false, false},
		{"an Allow of nothing", one(on(allow, bucket)), one(on(allow, bucket), allow(`"Action":[],"Resource":"*"`)), false, false, false},
		{"a Deny of nothing", one(all), one(all, on(deny, `[]`)), false, false, false},
		{"a wider Deny", one(all, deny(`"Action":"s3:*","Resource":"*"`)), one(all, deny(`"Action":"s3:Get*","Resource":"arn:aws:s3:::b",`+mfa)), true, false, false},
		{"another Condition", one(allow(`"Action":"*","Resource":"*",` + mfa)), one(allow(`"Action":"*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}`)), true, true, false},
		{"a variable in the Condition, Version differs", policyDoc("", allow(`"Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:a":"${aws:username}"}}`)), one(allow(`"Action":"*","Resource":"*","Condition":{"StringEquals":{"aws:a":"${aws:username}"}}`)), true, true, false},

		{"one Allow split by action", one(allow(`"Action":["s3:Get*","iam:GetUser"],"Resource":"*"`)), one(allow(`"Action":"s3:Get*","Resource":"*"`), allow(`"Action":"iam:GetUser","Resource":"*"`)), false, false, false},
		{"one Allow split by resource", one(allow(`"Action":"s3:Get*","Resource":["x","y"]`)), one(allow(`"Action":"s3:Get*","Resource":"x"`), allow(`"Action":"s3:Get*","Resource":"y"`)), false, false, false},
		{"one Allow split by both", one(allow(`"Action":["s3:Get*","s3:Put*"],"Resource":["x","y"]`)), one(allow(`"Action":["s3:Get*","s3:Put*"],"Resource":"x"`), allow(`"Action":"s3:Get*","Resource":"y"`), allow(`"Action":"s3:Put*","Resource":"y"`)), false, false, false},
		{"one Deny split by both", one(all, deny(`"Action":["s3:Get*","s3:Put*"],"Resource":["x","y"]`)), one(all, deny(`"Action":["s3:Get*","s3:Put*"],"Resource":"x"`), deny(`"Action":"s3:Get*","Resource":"y"`), deny(`"Action":"s3:Put*","Resource":"y"`)), false, false, false},
		{"A on x and B on y, both on both", one(allow(`"Action":"s3:Get*","Resource":"x"`), allow(`"Action":"s3:Put*","Resource":"y"`)), one(allow(`"Action":["s3:Get*","s3:Put*"],"Resource":["x","y"]`)), true, false, false},
		{"a Deny of both on both, of A on x and B on y", one(all, deny(`"Action":["s3:Get*","s3:Put*"],"Resource":["x","y"]`)), one(all, deny(`"Action":"s3:Get*","Resource":"x"`), deny(`"Action":"s3:Put*","Resource":"y"`)), true, false, false},
		{"one piece has a Condition", one(allow(`"Action":"s3:Get*","Resource":"*"`), allow(`"Action":"s3:Put*","Resource":"*",`+mfa)), one(allow(`"Action":["s3:Get*","s3:Put*"],"Resource":"*"`)), true, false, false},
		{"one Allow with a Condition, split", one(allow(`"Action":["s3:Get*","s3:Put*"],"Resource":"*",` + mfa)), one(allow(`"Action":"s3:Get*","Resource":"*",`+mfa), allow(`"Action":"s3:Put*","Resource":"*",`+mfa)), false, false, false},
		{"NotAction split by resource", one(allow(`"NotAction":"s3:*","Resource":["x","y"]`)), one(allow(`"NotAction":"s3:*","Resource":"x"`), allow(`"NotAction":"s3:*","Resource":"y"`)), false, false, false},
		{"NotAction is not split", one(allow(`"NotAction":["s3:*","ec2:*"],"Resource":"*"`), allow(`"Action":"ec2:*","Resource":"*"`)), one(allow(`"NotAction":"s3:*","Resource":"*"`)), true, false, false}, // the same, but not decided
		{"NotAction: fewer excluded", one(allow(`"NotAction":["iam:*","s3:*"],"Resource":"*"`)), one(allow(`"NotAction":"s3:Get*","Resource":"*"`)), true, false, false},
		{"NotAction beside the action", one(allow(`"Action":["iam:Get*","ec2:RunInstances"],"Resource":"*"`)), one(allow(`"NotAction":["s3:*","iam:Create*"],"Resource":"*"`)), true, false, false},
		{"NotAction overlaps the action", one(allow(`"NotAction":"iam:Create*","Resource":"*"`)), one(allow(`"Action":"iam:*","Resource":"*"`)), true, true, false},
		{"NotAction under *", one(allow(`"NotAction":"iam:*","Resource":"*"`)), one(all), true, false, false},
		{"NotResource: fewer excluded", one(allow(`"Action":"*","NotResource":["arn:aws:s3:::b*"]`)), one(allow(`"Action":"*","NotResource":` + bucket)), true, false, false},
		{"NotResource beside the resource", one(on(allow, `"arn:aws:s3:::c"`)), one(allow(`"Action":"*","NotResource":` + bucket)), true, false, false},
		{"NotResource may be the resource", one(on(allow, `"arn:aws:s3:::x-1"`)), one(allow(`"Action":"*","NotResource":` + tag)), true, true, false},

		{"an unknown variable under *", one(on(allow, tag)), one(on(allow, `"arn:aws:s3:::x-*"`)), true, false, false},
		{"an unknown variable may be the name", one(on(allow, tag)), one(on(allow, `"arn:aws:s3:::x-1"`)), true, true, false},
		{"an unknown variable without Version", policyDoc("", on(allow, tag)), one(on(allow, tag)), true, true, false}, // a key in S3 can have that name
	} {
		t.Run(c.name, func(t *testing.T) {
			opens := func(def, older string) bool {
				db := newDB(t)
				p := managed(t, db, "p", def)
				addVersion(t, db, p, "v1", false, older)
				addVersion(t, db, p, "v2", true, def)
				// The Deny covers its own removal, and has no other version.
				limit := `{"Statement":[{"Effect":"Deny","Action":["iam:CreatePolicyVersion","iam:Detach*"],"Resource":"*"}]}`
				attached := []string{p, managed(t, db, "set", setDefault), managed(t, db, "limit", limit)}
				addVersion(t, db, attached[2], "v1", true, limit)
				who := user
				if c.role {
					who = role
				}
				u := who(t, db, "u", attached...)
				return run(t, db).Evidence(u, "create_policy_version") != nil
			}
			if got := opens(c.narrow, c.wide); got != c.toWide {
				t.Errorf("to wide: open %v, want %v", got, c.toWide)
			}
			if got := opens(c.wide, c.narrow); got != c.toNarrow {
				t.Errorf("to narrow: open %v, want %v", got, c.toNarrow)
			}
		})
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
		if got := broader(principal{kind: "user", name: "u"}, doc(c.other), doc(c.def)); got != c.want {
			t.Errorf("broader(%s over %s) = %v, want %v", c.other, c.def, got, c.want)
		}
	}
}

// For every pair of short patterns: one covers the other only if it matches all
// that the other does, and they overlap whenever something matches both.
func TestPatternsAgainstEveryText(t *testing.T) {
	words := func(alphabet string, longest int) []string {
		out, last := []string{""}, []string{""}
		for range longest {
			var next []string
			for _, w := range last {
				for _, c := range alphabet {
					next = append(next, w+string(c))
				}
			}
			out, last = append(out, next...), next
		}
		return out
	}
	texts := words("abc", 5) // c is in no pattern
	pats := words("ab*?", 3)
	matches := map[string][]bool{}
	for _, p := range pats {
		for _, text := range texts {
			matches[p] = append(matches[p], glob(p, text))
		}
	}
	missed := 0
	for _, x := range pats {
		for _, y := range pats {
			all, both := true, false
			for i := range texts {
				all = all && (matches[x][i] || !matches[y][i])
				both = both || matches[x][i] && matches[y][i]
			}
			a, b := pattern{text: x, read: x}, pattern{text: y, read: y}
			if a.covers(b) && !all {
				t.Errorf("%q covers %q, but does not match all of it", x, y)
			}
			if !a.overlaps(b) && both {
				t.Errorf("%q and %q overlap", x, y)
			}
			if all && !a.covers(b) {
				missed++ // counts as broader: safe
			}
		}
	}
	t.Logf("%d pairs, %d that cover and are not seen to", len(pats)*len(pats), missed)
}

package iam

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/transform"
)

const readObjects = `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`

// The two false alarms a security engineer found.
func TestTargetWithoutPermissionsIsNoEscalation(t *testing.T) {
	db := newDB(t)
	keys := user(t, db, "keys", managed(t, db, "keys", allow("iam:CreateAccessKey", acct+"user/nobody")))
	user(t, db, "nobody")
	pass := user(t, db, "pass", managed(t, db, "pass", lambdaPassRole))
	serviceRole(t, db, "empty", trusts(`"lambda.amazonaws.com"`))
	s := run(t, db)
	if g := s.Evidence(keys, "create_access_key"); g != nil {
		t.Errorf("create_access_key: %+v, want none: the user has no permissions", g)
	}
	if g := s.Evidence(pass, "passrole_createfunction"); g != nil {
		t.Errorf("passrole_createfunction: %+v, want none: the role has no policies", g)
	}
}

// A Deny or boundary on the principal closes a path as a fix, and opens none:
// a role gives more only through something that the role may do.
func TestDenyFixClosesThePath(t *testing.T) {
	const assumeAll = `{"Statement":[{"Effect":"Allow","Action":["sts:AssumeRole","s3:GetObject"],"Resource":"*"}]}`
	const createKey, strongRole = "iam:CreateAccessKey", acct + "role/strong"
	secret := allow("*", "arn:aws:s3:::secret/*")
	for _, c := range []struct {
		name     string
		mine     []string
		boundary string
		roles    map[string]string // name: its policy
		want     []string          // targets
		delta    []string
	}{
		{name: "before the fix", roles: map[string]string{"strong": secret, "harmless": ""}, want: []string{strongRole}, delta: []string{"* on arn:aws:s3:::secret/* (the principal's policies don't allow all of it)"}},
		{name: "a", mine: []string{doc("", "Deny", "sts:AssumeRole", "Resource", strongRole)}, roles: map[string]string{"strong": secret, "harmless": ""}},
		{name: "b", mine: []string{doc("", "Deny", "sts:AssumeRole", "Resource", strongRole)}, roles: map[string]string{"strong": secret, "harmless": readObjects}},
		{name: "c", mine: []string{doc("", "Deny", createKey, "Resource", "*")}, roles: map[string]string{"r": allow(createKey, "*")}, want: []string{acct + "role/r"}, delta: []string{createKey + " (the principal is denied it)"}},
		{name: "c, and the user has an Allow too", mine: []string{allow(createKey, "*"), doc("", "Deny", createKey, "Resource", "*")}, roles: map[string]string{"r": allow(createKey, "*")}, want: []string{acct + "role/r"}, delta: []string{createKey + " (the principal is denied it)"}},
		{name: "d", mine: []string{doc("", "Deny", createKey, "Resource", "*")}, roles: map[string]string{"r": ""}},
		{name: "e: a", boundary: policyDoc("", `{"Effect":"Allow","Action":"s3:*","Resource":"*"}`, `{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"`+acct+`role/harmless"}`), roles: map[string]string{"strong": secret, "harmless": ""}},
		{name: "e: c", mine: []string{allow(createKey, "*")}, boundary: assumeAll, roles: map[string]string{"r": allow(createKey, "*")}, want: []string{acct + "role/r"}, delta: []string{createKey + " (the principal's permissions boundary doesn't allow all of it)"}},
		{name: "e: d", mine: []string{allow(createKey, "*")}, boundary: assumeAll, roles: map[string]string{"r": ""}},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			var mine []string
			for i, d := range append([]string{assumeAll}, c.mine...) {
				mine = append(mine, managed(t, db, fmt.Sprint("mine", i), d))
			}
			u := user(t, db, "u", mine...)
			if c.boundary != "" {
				setBoundary(t, db, "iam_user", u, managed(t, db, "boundary", c.boundary))
			}
			for name, d := range c.roles {
				var attached []string
				if d != "" {
					attached = []string{managed(t, db, name, d)}
				}
				r := role(t, db, name, attached...)
				exec(t, db, `UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, trustAWS(acct+"root"), r)
			}
			s := run(t, db)
			if got := targets(t, s, u, "assume_role"); !slices.Equal(got, c.want) {
				t.Errorf("targets %q, want %q", got, c.want)
			}
			if got := deltaOf(t, s, u, "assume_role"); !slices.Equal(got, c.delta) {
				t.Errorf("permission_delta %q, want %q", got, c.delta)
			}
		})
	}
}

// comparedPaths are the paths that use what the target already has.
func comparedPaths(t *testing.T) []Path {
	t.Helper()
	paths, err := Paths()
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{"create_access_key", "create_login_profile", "update_login_profile", "add_user_to_group", "update_trust_policy", "assume_role"}
	out := slices.DeleteFunc(paths, func(p Path) bool { return p.Target != "service_role" && !slices.Contains(fields, p.Field) })
	if len(out) != 16 {
		t.Fatalf("%d paths compare, want 6 and the 10 with a service role", len(out))
	}
	return out
}

// target makes what the path's first action reaches, with these policies.
func target(t *testing.T, db *sql.DB, p Path, name string, attached ...string) string {
	switch p.Target {
	case "other_user":
		return user(t, db, name, attached...)
	case "group":
		return group(t, db, name, attached...)
	}
	r := role(t, db, name, attached...)
	trust := `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"` + acct + `root","Service":"` + p.Service + `"}}]}`
	exec(t, db, `UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, trust, r)
	return r
}

func TestOnlyTargetsThatGiveMore(t *testing.T) {
	for _, path := range comparedPaths(t) {
		for _, c := range []struct {
			name                    string
			harmless, strong, equal bool
		}{
			{name: "no target"},
			{name: "harmless", harmless: true},
			{name: "stronger", strong: true},
			{name: "one of each", harmless: true, strong: true},
			{name: "equal", equal: true},
		} {
			t.Run(path.PathfindingID+" "+c.name, func(t *testing.T) {
				db := newDB(t)
				pol := managed(t, db, "p", statement1(path.Actions...))
				u := user(t, db, "u", pol)
				var want []string
				if c.harmless {
					target(t, db, path, "harmless")
				}
				if c.equal {
					target(t, db, path, "equal", pol)
				}
				if c.strong {
					want = []string{target(t, db, path, "strong", managed(t, db, "read", readObjects))}
				}
				s := run(t, db)
				if got := targets(t, s, u, path.Field); !slices.Equal(got, want) || (s.Evidence(u, path.Field) != nil) != c.strong {
					t.Errorf("targets %q, grants %+v, want %q", got, s.Evidence(u, path.Field), want)
				}
			})
		}
	}
}

// moreCase is a principal u that may create access keys for the user bob.
type moreCase struct {
	name string
	mine []string // u's other policies
	his  []string // bob's
	// the rest of the account
	setup func(t *testing.T, db *sql.DB, u, bob string)
	open  bool
}

func (c moreCase) run(t *testing.T) (*Snapshot, string) {
	db := newDB(t)
	attach := func(who string, docs []string) (arns []string) {
		for i, d := range docs {
			arns = append(arns, managed(t, db, fmt.Sprint(who, i), d))
		}
		return arns
	}
	u := user(t, db, "u", attach("u", append([]string{allow("iam:CreateAccessKey", acct+"user/bob")}, c.mine...))...)
	bob := user(t, db, "bob", attach("bob", c.his)...)
	if c.setup != nil {
		c.setup(t, db, u, bob)
	}
	return run(t, db), u
}

func moreCases() []moreCase {
	const mfa, region = `{"Bool":{"aws:MultiFactorAuthPresent":"true"}}`, `{"StringEquals":{"aws:RequestedRegion":"eu-west-1"}}`
	read := func(effect, condition string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"` + effect + `","Action":"s3:GetObject","Resource":"*","Condition":` + condition + `}]}`
	}
	deny := `{"Statement":[{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}]}`
	self := doc("2012-10-17", "Allow", "iam:ChangePassword", "Resource", acct+"user/${aws:username}")
	tagged := doc("2012-10-17", "Allow", "s3:GetObject", "Resource", "arn:aws:s3:::"+team+"/*")
	strongRole := func(t *testing.T, db *sql.DB, trusted string) {
		strong(t, db, serviceRole(t, db, "strong", trustAWS(trusted)))
	}
	bound := func(who ...string) func(*testing.T, *sql.DB, string, string) {
		return func(t *testing.T, db *sql.DB, u, bob string) {
			for i, d := range who {
				if d != "" {
					setBoundary(t, db, "iam_user", []string{u, bob}[i], managed(t, db, fmt.Sprint("boundary", i), d))
				}
			}
		}
	}
	versions := func(old string) func(*testing.T, *sql.DB, string, string) {
		return func(t *testing.T, db *sql.DB, _, _ string) {
			addVersion(t, db, acct+"policy/bob0", "v1", false, old)
			addVersion(t, db, acct+"policy/bob0", "v2", true, allow("iam:CreateAccessKey", acct+"user/bob"))
		}
	}
	same := []string{allow("iam:CreateAccessKey", acct+"user/bob")}
	team := func(t *testing.T, db *sql.DB, _, bob string) { member(t, db, bob, group(t, db, "team")) }
	return []moreCase{
		{name: "a: another resource", mine: []string{allow("s3:GetObject", "arn:aws:s3:::a/*")}, his: []string{allow("s3:GetObject", "arn:aws:s3:::b/*")}, open: true},
		{name: "a: less", mine: []string{allow("s3:*", "*")}, his: []string{readObjects}},
		{name: "a: split over two policies", mine: []string{allow("s3:GetObject", "*"), allow("s3:PutObject", "*")}, his: []string{statement1("s3:GetObject", "s3:PutObject")}},
		{name: "a: through a group", setup: func(t *testing.T, db *sql.DB, _, bob string) {
			member(t, db, bob, group(t, db, "readers", managed(t, db, "read", readObjects)))
		}, open: true},
		{name: "a: only the principal has a Deny, of nothing the target may do", mine: []string{deny}},
		{name: "a: only the principal has a Deny, of all the target may do", mine: []string{deny, allow("s3:*", "*")}, his: []string{allow("s3:DeleteObject", "*")}, open: true},
		{name: "a: only the principal has a Deny, of a part", mine: []string{deny, allow("s3:*", "*")}, his: []string{allow("s3:*", "*")}, open: true},
		{name: "a: a Deny of another resource", mine: []string{doc("", "Deny", "s3:*", "Resource", "arn:aws:s3:::a/*"), allow("s3:*", "*")}, his: []string{allow("s3:*", "arn:aws:s3:::b/*")}},
		{name: "a: a Deny of a part of the resources", mine: []string{doc("", "Deny", "s3:*", "Resource", "arn:aws:s3:::a/*"), allow("s3:*", "*")}, his: []string{allow("s3:GetObject", "*")}, open: true},
		{name: "a: a Deny of what the principal isn't allowed", mine: []string{deny}, his: []string{allow("s3:DeleteObject", "*")}, open: true},
		{name: "a: both have a Deny of a part", mine: []string{deny, allow("s3:*", "*")}, his: []string{deny, allow("s3:*", "*")}},
		{name: "a: a Deny that overlaps, and both have it", mine: []string{allow("s3:*", "*"), doc("", "Deny", "s3:*Object", "Resource", "*")}, his: []string{allow("s3:Get*", "*"), doc("", "Deny", "s3:*Object", "Resource", "*")}},
		{name: "a: the target's narrower Deny blocks all it may do", mine: []string{allow("s3:*", "*"), doc("", "Deny", "s3:*", "Resource", "*")}, his: []string{allow("s3:DeleteObject", "*"), deny}},
		{name: "a: the target's Deny blocks what only it is allowed", his: []string{allow("s3:DeleteObject", "*"), deny}},
		{name: "undecided: the target's Deny has a Condition", his: []string{readObjects, read("Deny", mfa)}, open: true},
		{name: "undecided: a Deny of a NotAction", mine: []string{allow("s3:*", "*"), policyDoc("", `{"Effect":"Deny","NotAction":["iam:*","s3:Get*"],"Resource":"*"}`)}, his: []string{allow("s3:*", "*")}, open: true},
		{name: "a: a Deny of a NotAction that has it", mine: []string{allow("s3:*", "*"), policyDoc("", `{"Effect":"Deny","NotAction":["iam:*","s3:Get*"],"Resource":"*"}`)}, his: []string{readObjects}},
		{name: "a: a Deny of a NotResource that has it", mine: []string{allow("s3:*", "*"), policyDoc("", `{"Effect":"Deny","Action":"s3:*","NotResource":"arn:aws:s3:::b/*"}`)}, his: []string{allow("s3:*", "arn:aws:s3:::b/*")}},
		{name: "a: both have the Deny", mine: []string{deny}, his: []string{deny}},
		{name: "a: only the target has a Deny", his: []string{deny}},
		{name: "a: only the principal has a boundary, and the target may do nothing", setup: bound(allow("iam:*", "*"))},
		{name: "a: only the principal has a boundary", mine: []string{readObjects}, his: []string{readObjects}, setup: bound(allow("iam:*", "*")), open: true},
		{name: "a: the principal's boundary allows it", mine: []string{readObjects}, his: []string{readObjects}, setup: bound(statement1("iam:*", "s3:Get*"))},
		{name: "a: the principal's boundary allows a part", mine: []string{allow("s3:*", "*")}, his: []string{allow("s3:*", "*")}, setup: bound(statement1("iam:*", "s3:Get*")), open: true},
		{name: "a: the same boundary", setup: bound(allow("iam:*", "*"), allow("iam:*", "*"))},
		{name: "a: the same boundary, wider policies", mine: []string{allow("*", "arn:x")}, his: []string{allow("*", "arn:x")}, setup: bound(allow("iam:*", "*"), allow("iam:*", "*"))},
		{name: "a: the same boundary, it overlaps", mine: []string{allow("iam:*User", "arn:x")}, his: []string{allow("iam:*User", "arn:x")}, setup: bound(allow("iam:Create*", "*"), allow("iam:Create*", "*"))},
		{name: "a: a wider boundary, and the target may do nothing", setup: bound(allow("iam:*", "*"), allow("*", "*"))},
		{name: "a: a wider boundary", mine: []string{allow("*", "arn:x")}, his: []string{allow("*", "arn:x")}, setup: bound(allow("iam:*", "*"), statement1("iam:*", "s3:*")), open: true},
		{name: "a: the target's boundary blocks what only it is allowed", his: []string{readObjects}, setup: bound("", allow("iam:*", "*"))},
		{name: "undecided: both have the boundary, with a Condition", mine: []string{readObjects}, his: []string{readObjects}, setup: bound(policyDoc("", `{"Effect":"Allow","Action":"iam:*","Resource":"*"}`, `{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":`+mfa+`}`), read("Allow", mfa)), open: true},
		{name: "a: only the target has a boundary", setup: bound("", allow("iam:*", "*"))},
		{name: "a: a Deny in the principal's boundary, of nothing the target may do", setup: bound(policyDoc("", `{"Effect":"Allow","Action":"*","Resource":"*"}`, `{"Effect":"Deny","Action":"s3:*","Resource":"*"}`), allow("*", "*"))},
		{name: "a: a Deny in the principal's boundary", mine: []string{readObjects}, his: []string{readObjects}, setup: bound(policyDoc("", `{"Effect":"Allow","Action":"*","Resource":"*"}`, `{"Effect":"Deny","Action":"s3:*","Resource":"*"}`), allow("*", "*")), open: true},

		{name: "undecided: only the principal has the Condition", mine: []string{read("Allow", mfa)}, his: []string{readObjects}, open: true},
		{name: "undecided: both have it, and it depends on the caller", mine: []string{read("Allow", mfa)}, his: []string{read("Allow", mfa)}, open: true},
		{name: "a Deny with a Condition, of nothing the target may do", mine: []string{read("Deny", mfa)}, his: []string{read("Deny", mfa)}},
		{name: "undecided: the target's Deny has it", mine: []string{readObjects, read("Deny", mfa)}, his: []string{readObjects, read("Deny", mfa)}, open: true},
		{name: "both have the Deny, the caller changes nothing", mine: []string{readObjects, read("Deny", region)}, his: []string{readObjects, read("Deny", region)}},
		{name: "both have it, the caller changes nothing", mine: []string{read("Allow", region)}, his: []string{read("Allow", region)}},
		{name: "undecided: a variable makes it depend on the caller", mine: []string{read("Allow", `{"StringEquals":{"aws:RequestedRegion":"${aws:PrincipalTag/r}"}}`)}, his: []string{read("Allow", `{"StringEquals":{"aws:RequestedRegion":"${aws:PrincipalTag/r}"}}`)}, open: true},
		{name: "a date that can't hold gives nothing", his: []string{read("Allow", `{"DateLessThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"}}`)}},
		{name: "a date that holds is no Condition", mine: []string{read("Allow", `{"DateGreaterThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"}}`)}, his: []string{readObjects}},

		{name: "variable: the target's own name", mine: []string{self}, his: []string{self}, open: true},
		{name: "variable: covered for every name", mine: []string{allow("iam:ChangePassword", "*")}, his: []string{self}},
		{name: "variable: covered for the target's name only", mine: []string{allow("iam:ChangePassword", acct+"user/bob")}, his: []string{self}},
		{name: "undecided: a variable of each caller", mine: []string{tagged}, his: []string{tagged}, open: true},

		{name: "b: only the trust policy names it", setup: func(t *testing.T, db *sql.DB, _, bob string) { strongRole(t, db, bob) }, open: true},
		{name: "b: the role gives nothing", setup: func(t *testing.T, db *sql.DB, _, bob string) { serviceRole(t, db, "weak", trustAWS(bob)) }},
		{name: "b: through a second role", setup: func(t *testing.T, db *sql.DB, _, bob string) {
			strongRole(t, db, serviceRole(t, db, "first", trustAWS(bob)))
		}, open: true},
		{name: "b: a cycle of harmless roles", setup: func(t *testing.T, db *sql.DB, _, bob string) {
			exec(t, db, `INSERT INTO iam_role (arn, name, assume_role_policy) VALUES (?, 'a', ?)`, acct+"role/a", strings.Replace(trustAWS("X"), `"X"`, `["`+bob+`","`+acct+`role/b"]`, 1))
			serviceRole(t, db, "b", trustAWS(acct+"role/a"))
		}},
		{name: "b: a cycle with a strong role", setup: func(t *testing.T, db *sql.DB, _, bob string) {
			exec(t, db, `INSERT INTO iam_role (arn, name, assume_role_policy) VALUES (?, 'a', ?)`, acct+"role/a", strings.Replace(trustAWS("X"), `"X"`, `["`+bob+`","`+acct+`role/b"]`, 1))
			strongRole(t, db, serviceRole(t, db, "b", trustAWS(acct+"role/a")))
		}, open: true},
		{name: "b: a role that the principal can raise", mine: []string{allow("iam:AttachRolePolicy", "*")}, setup: func(t *testing.T, db *sql.DB, _, bob string) { serviceRole(t, db, "weak", trustAWS(bob)) }, open: true},

		{name: "c: attach a policy", mine: []string{allow("iam:AttachUserPolicy", acct+"user/bob")}, open: true},
		{name: "c: put a policy", mine: []string{allow("iam:PutUserPolicy", acct+"user/bob")}, open: true},
		{name: "c: attach to another user", mine: []string{allow("iam:AttachUserPolicy", acct+"user/carol")}},
		{name: "c: attach, but a Deny blocks it", mine: []string{allow("iam:AttachUserPolicy", "*"), allow("s3:*", "*"), `{"Statement":[{"Effect":"Deny","Action":"iam:Attach*","Resource":"*"}]}`},
			his: []string{`{"Statement":[{"Effect":"Deny","Action":"iam:Attach*","Resource":"*"}]}`}},
		{name: "c: attach to its group", mine: []string{allow("iam:AttachGroupPolicy", "*")}, setup: team, open: true},
		{name: "c: put on its group", mine: []string{allow("iam:PutGroupPolicy", "*")}, setup: team, open: true},
		{name: "c: attach to a group without it", mine: []string{allow("iam:AttachGroupPolicy", "*")}, setup: func(t *testing.T, db *sql.DB, _, _ string) { group(t, db, "team") }},
		{name: "c: create a version of its policy", mine: []string{allow("iam:CreatePolicyVersion", acct+"policy/bob0")}, his: same, open: true},
		{name: "c: create a version of another policy", mine: []string{allow("iam:CreatePolicyVersion", acct+"policy/other")}, his: same},
		{name: "c: switch to a broader version", mine: []string{allow("iam:SetDefaultPolicyVersion", acct+"policy/bob0")}, his: same, setup: versions(allow("*", "*")), open: true},
		{name: "c: switch, but no version is broader", mine: []string{allow("iam:SetDefaultPolicyVersion", acct+"policy/bob0")}, his: same, setup: versions(`{"Statement":[]}`)},
		{name: "c: switch, but the snapshot has no versions", mine: []string{allow("iam:SetDefaultPolicyVersion", acct+"policy/bob0")}, his: same, open: true},
	}
}

func TestGivesMore(t *testing.T) {
	for _, c := range moreCases() {
		t.Run(c.name, func(t *testing.T) {
			s, u := c.run(t)
			if g := s.Evidence(u, "create_access_key"); (g != nil) != c.open {
				t.Errorf("grants %+v, want open %v", g, c.open)
			}
		})
	}
}

// c for a role and a group: a policy added to a harmless one, then the path.
func TestRaisedRoleAndGroup(t *testing.T) {
	for _, path := range comparedPaths(t) {
		kind := map[string]string{"group": "Group", "other_user": "User"}[path.Target]
		if kind == "" {
			kind = "Role"
		}
		for _, action := range []string{"iam:Attach" + kind + "Policy", "iam:Put" + kind + "Policy", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"} {
			db := newDB(t)
			u := user(t, db, "u", managed(t, db, "p", statement1(append([]string{action}, path.Actions...)...)))
			var attached []string
			if strings.HasSuffix(action, "Version") {
				attached = []string{withVersions(t, db, "his", `{"Statement":[]}`)}
			}
			want := []string{target(t, db, path, "target", attached...)}
			if got := targets(t, run(t, db), u, path.Field); !slices.Equal(got, want) {
				t.Errorf("%s with %s: targets %q, want %q", path.PathfindingID, action, got, want)
			}
		}
	}
}

// Who joins a group keeps its own policies, Deny and boundary, and the group's
// variables are read as the one who joins.
func TestJoiningAGroup(t *testing.T) {
	join := allow("iam:AddUserToGroup", "*")
	deny := `{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`
	self := doc("2012-10-17", "Allow", "iam:ChangePassword", "Resource", acct+"user/${aws:username}")
	for _, c := range []struct {
		name    string
		mine    string // u's or the role's second policy
		group   string
		role    bool
		bounded bool
		member  bool
		open    bool
	}{
		{name: "the Deny stays", mine: deny, group: join},
		{name: "the Deny blocks what only the group allows", mine: deny, group: readObjects},
		{name: "the Deny blocks a part of it", mine: deny, group: statement1("s3:GetObject", "sqs:SendMessage"), open: true},
		{name: "the boundary stays", mine: join, group: join, bounded: true},
		{name: "the boundary blocks what only the group allows", mine: join, group: readObjects, bounded: true},
		{name: "the boundary blocks a part of it", mine: join, group: statement1("s3:GetObject", "iam:CreateUser"), bounded: true, open: true},
		{name: "the same variable, the same user", mine: self, group: self},
		{name: "a variable", mine: join, group: self, open: true},
		{name: "a role adds some user", mine: self, group: self, role: true, open: true},
		{name: "a role adds some user to a harmless group", mine: join, group: join, role: true},
		{name: "a member already", mine: allow("iam:AttachGroupPolicy", "*"), group: readObjects, member: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			make, table := user, "iam_user"
			if c.role {
				make, table = role, "iam_role"
			}
			p := make(t, db, "p", managed(t, db, "join", join), managed(t, db, "mine", c.mine))
			g := group(t, db, "g", managed(t, db, "group", c.group))
			if c.bounded {
				setBoundary(t, db, table, p, managed(t, db, "boundary", allow("iam:*", "*")))
			}
			if c.member {
				member(t, db, p, g)
			}
			if got := run(t, db).Evidence(p, "add_user_to_group"); (got != nil) != c.open {
				t.Errorf("grants %+v, want open %v", got, c.open)
			}
		})
	}
}

// A role gives itself nothing, although it may raise itself: attach_role_policy
// says that.
func TestOwnRoleGivesNothingMore(t *testing.T) {
	db := newDB(t)
	r := serviceRole(t, db, "r", trusts(`"lambda.amazonaws.com"`))
	exec(t, db, `UPDATE iam_role SET attached_policy_arns = json_array(?) WHERE arn = ?`,
		managed(t, db, "p", statement1("iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy", "iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction")), r)
	if got := run(t, db).Fields(r); !slices.Equal(got, []string{"attach_role_policy"}) {
		t.Errorf("open: %q, want attach_role_policy only", got)
	}
}

// The paths that add permissions themselves compare nothing, and keep their
// latent form.
func TestPathsThatAddPermissionsCompareNothing(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u", managed(t, db, "p", statement1("iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:CreateAccessKey")))
	latent := run(t, db)
	bob, r := user(t, db, "bob"), role(t, db, "r")
	s := run(t, db)
	for field, want := range map[string]string{"attach_role_policy": r, "put_role_policy": r, "put_user_policy_access_key": bob, "attach_user_policy_access_key": bob} {
		if got := targets(t, s, u, field); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: targets %q, want %s", field, got, want)
		}
		if g := latent.Evidence(u, field); len(g) == 0 || g[0].Latent == "" {
			t.Errorf("%s without a target: %+v, want it latent", field, g)
		}
	}
}

// deltaOf is permission_delta as the observation has it.
func deltaOf(t *testing.T, s *Snapshot, asset, field string) []string {
	t.Helper()
	var out []string
	list, _ := escalation(t, s, asset)[field]["permission_delta"].([]any)
	for _, d := range list {
		out = append(out, d.(string))
	}
	return out
}

func TestPermissionDelta(t *testing.T) {
	const bob, r = acct + "user/bob", acct + "role/"
	want := map[string][]string{
		"a: another resource": {"s3:GetObject on arn:aws:s3:::b/* (the principal's policies don't allow all of it)"},
		"a: through a group":  {"s3:GetObject (the principal's policies don't allow all of it)"},
		"a: only the principal has a Deny, of all the target may do": {"s3:DeleteObject (the principal is denied it)"},
		"a: only the principal has a Deny, of a part":                {"s3:DeleteObject (the principal is denied it)"},
		"a: a Deny of a part of the resources":                       {"s3:GetObject on arn:aws:s3:::a/* (the principal is denied it)"},
		"a: a Deny of what the principal isn't allowed":              {"s3:DeleteObject (the principal is denied it)"},
		"a: only the principal has a boundary":                       {"s3:GetObject (the principal's permissions boundary doesn't allow all of it)"},
		"a: a wider boundary":                                        {"s3:* on arn:x (the principal's permissions boundary doesn't allow all of it)"},
		"a: a Deny in the principal's boundary":                      {"s3:GetObject (the principal is denied it)"},
		"undecided: the target's Deny has it":                        {"s3:GetObject (the principal is denied it, with a Condition)"},
		"undecided: both have it, and it depends on the caller":      {"s3:GetObject (with a Condition) (the principal's policies don't allow all of it)"},
		"variable: the target's own name":                            {"iam:ChangePassword on " + acct + "user/${aws:username} (the principal's policies don't allow all of it)"},
		"b: only the trust policy names it":                          {"it can assume " + r + "strong"},
		"b: through a second role":                                   {"it can assume " + r + "strong"},
		"b: a cycle with a strong role":                              {"it can assume " + r + "strong"},
		"c: attach a policy":                                         {"the principal can iam:AttachUserPolicy on " + bob},
		"c: put on its group":                                        {"the principal can iam:PutGroupPolicy on " + acct + "group/team"},
		"c: switch to a broader version":                             {"the principal can iam:SetDefaultPolicyVersion on " + acct + "policy/bob0"},
	}
	for _, c := range moreCases() {
		s, u := c.run(t)
		got := deltaOf(t, s, u, "create_access_key")
		if (len(got) > 0) != c.open {
			t.Errorf("%s: permission_delta %q, open %v", c.name, got, c.open)
		}
		if w, ok := want[c.name]; ok && !slices.Equal(got, w) {
			t.Errorf("%s: permission_delta %q, want %q", c.name, got, w)
		}
		delete(want, c.name)
	}
	if len(want) > 0 {
		t.Errorf("no such case: %v", want)
	}
}

// Every path that compares has permission_delta when it is open, and no other
// path does. It says only what the listed targets give, each thing once.
func TestPermissionDeltaOnComparedPathsOnly(t *testing.T) {
	db := newDB(t)
	read := managed(t, db, "read", readObjects)
	var actions []string
	compared := map[string]bool{}
	for _, p := range comparedPaths(t) {
		compared[p.Field] = true
		actions = append(actions, p.Actions...)
	}
	u := user(t, db, "u", managed(t, db, "p", statement1(append(actions, "iam:PutUserPolicy", "iam:UpdateLoginProfile")...)),
		managed(t, db, "raise", allow("iam:AttachRolePolicy", acct+"role/none")), managed(t, db, "deny", `{"Statement":[{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"`+acct+`user/v*"}]}`),
	)
	user(t, db, "v1", read, managed(t, db, "same", `{"Statement":[{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"`+acct+`user/v*"},{"Effect":"Allow","Action":"NotListed:*","Resource":"arn:x"}]}`))
	group(t, db, "readers", read)
	for i, p := range comparedPaths(t) {
		if p.Service != "" {
			target(t, db, p, fmt.Sprint("r", i), read)
		}
	}
	s := run(t, db)
	for field, f := range escalation(t, s, u) {
		_, has := f["permission_delta"]
		if has != (compared[field] && f["present"] == true) || compared[field] && f["present"] != true {
			t.Errorf("%s: %v", field, f)
		}
	}
	if got, want := deltaOf(t, s, u, "create_access_key"), []string{"NotListed:* on arn:x (the principal's policies don't allow all of it)", "s3:GetObject (the principal's policies don't allow all of it)"}; !slices.Equal(got, want) {
		t.Errorf("create_access_key: %q, want %q", got, want)
	}
	if got, want := deltaOf(t, s, u, "assume_role"), []string{"s3:GetObject (the principal's policies don't allow all of it)"}; !slices.Equal(got, want) {
		t.Errorf("assume_role: %q, want %q", got, want)
	}
}

// The schema has the key, and only for a path that is open.
func TestSchemaDeclaresPermissionDelta(t *testing.T) {
	var s struct {
		Defs struct {
			EscalationField struct {
				Properties map[string]struct {
					MinItems int
				}
				Else struct {
					Properties map[string]any
				}
			}
		} `json:"$defs"`
	}
	if err := json.Unmarshal(transform.PipelineSchema, &s); err != nil {
		t.Fatal(err)
	}
	f := s.Defs.EscalationField
	if f.Properties["permission_delta"].MinItems != 1 || f.Else.Properties["permission_delta"] != false {
		t.Errorf("EscalationField: %+v", f)
	}
}

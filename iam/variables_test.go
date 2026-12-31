package iam

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const team = "${aws:PrincipalTag/team}"

// doc is a policy with one statement; no version leaves Version out.
func doc(version, effect, action, element string, patterns ...string) string {
	d := map[string]any{"Statement": []any{map[string]any{"Effect": effect, "Action": action, element: patterns}}}
	if version != "" {
		d["Version"] = version
	}
	b, _ := json.Marshal(d)
	return string(b)
}

// variableCases say which of the targets alice, x-1, y, s*r/z and d$/z a
// pattern covers, for the user alice or a role: yes, or maybe, when only a
// variable's value could tell.
var variableCases = []struct {
	version, caller, pattern string
	yes, maybe               []string
	undecided                string // the variable, when maybe is not empty
}{
	{"2012-10-17", "user", "${aws:username}", []string{"alice"}, nil, ""},
	{"2012-10-17", "user", "${AWS:UserName}", []string{"alice"}, nil, ""},
	{"2012-10-17", "user", "${aws:username, 'x-1'}", []string{"alice"}, nil, ""},
	{"2012-10-17", "role", "${aws:username}", nil, nil, ""},
	{"2012-10-17", "role", "${AWS:UserName}*", nil, nil, ""},
	{"2012-10-17", "role", "${aws:username, 'x-1'}", []string{"x-1"}, nil, ""},
	{"2012-10-17", "role", "x-1${aws:username, ''}", []string{"x-1"}, nil, ""},
	{"2012-10-17", "role", "${aws:username, 'x*'}", nil, []string{"alice", "d$/z", "s*r/z", "x-1", "y"}, "${aws:username, 'x*'}"}, // AWS doesn't say what * is here
	{"2012-10-17", "role", "${aws:username}" + team, nil, nil, ""},
	{"2012-10-17", "user", "s${*}r/z", []string{"s*r/z"}, nil, ""},
	{"2012-10-17", "user", "x${*}1", nil, nil, ""},
	{"2012-10-17", "user", "x${?}1", nil, nil, ""},
	{"2012-10-17", "user", "d${$}/z", []string{"d$/z"}, nil, ""},
	{"2012-10-17", "user", "x-" + team, nil, []string{"x-1"}, team},
	{"2012-10-17", "user", "x-${aws:PrincipalTag/team, '1'}", nil, []string{"x-1"}, "${aws:PrincipalTag/team, '1'}"},
	{"2012-10-17", "role", team, nil, []string{"alice", "d$/z", "s*r/z", "x-1", "y"}, team},
	{"2008-10-17", "user", "${aws:username}", nil, nil, ""},
	{"2008-10-17", "user", "x-" + team, nil, nil, ""},
	{"2008-10-17", "user", "d${$}/z", nil, nil, ""},
	{"", "user", "${aws:username}", nil, nil, ""},
	{"", "role", "${aws:username, 'x-1'}", nil, nil, ""},
	{"", "role", "x-" + team, nil, nil, ""},
	{"", "user", "x-*", []string{"x-1"}, nil, ""},
}

// Every rule for variables: in an Allow, a Deny and a boundary, through
// Resource and NotResource, when the target is a user, a role whose trust
// policy needs an identity policy too, or a policy with a version that isn't
// the default.
func TestVariables(t *testing.T) {
	names := []string{"alice", "d$/z", "s*r/z", "x-1", "y"}
	for _, family := range []struct{ kind, action, field string }{
		{"user", "iam:PutUserPolicy", "put_user_policy"},
		{"role", "sts:AssumeRole", "assume_role"},
		{"policy", "iam:SetDefaultPolicyVersion", "create_policy_version"},
	} {
		for _, c := range variableCases {
			for _, element := range []string{"Resource", "NotResource"} {
				for _, use := range []string{"Allow", "Deny", "boundary"} {
					t.Run(fmt.Sprintf("%s/%s/%s/%s %s %s", family.kind, use, element, c.version, c.caller, c.pattern), func(t *testing.T) {
						t.Parallel()
						db := newDB(t)
						effect := "Allow"
						if use == "Deny" {
							effect = use
						}
						text := doc(c.version, effect, family.action, element, acct+family.kind+"/"+c.pattern)
						tested := managed(t, db, "tested", text)
						addVersion(t, db, tested, "v1", true, text) // the only one, so the caller can't switch it to get rid of its Deny
						attached := []string{tested}
						if use != "Allow" {
							attached = []string{managed(t, db, "all", allow(family.action, "*"))}
						}
						if use == "Deny" {
							attached = append(attached, tested)
						}
						for _, n := range names {
							switch {
							case family.kind == "role":
								strong(t, db, serviceRole(t, db, n, trustAWS(acct+"root")))
							case family.kind == "policy":
								attached = append(attached, withVersions(t, db, n, allow("s3:GetObject", "*")))
							case n != "alice" || c.caller == "role":
								user(t, db, n)
							}
						}
						var caller string
						if c.caller == "user" {
							caller = user(t, db, "alice", attached...)
						} else {
							caller = role(t, db, "app", attached...)
						}
						if use == "boundary" {
							setBoundary(t, db, "iam_"+c.caller, caller, tested)
						}

						var want, wantUndecided []string
						for _, n := range names {
							maybe := slices.Contains(c.maybe, n)
							covered := slices.Contains(c.yes, n) != (element == "NotResource")
							if maybe || covered != (use == "Deny") {
								want = append(want, acct+family.kind+"/"+n)
							}
							if maybe && use != "boundary" {
								wantUndecided = []string{strings.TrimPrefix(use+" ", "Allow ") + "Resource:" + c.undecided}
							}
						}
						s := run(t, db)
						if got := targets(t, s, caller, family.field); !slices.Equal(got, want) {
							t.Errorf("reaches %q, want %q", got, want)
						}
						if got := undecidedOf(s.Evidence(caller, family.field)); !slices.Equal(got, wantUndecided) {
							t.Errorf("undecided %q, want %q", got, wantUndecided)
						}
					})
				}
			}
		}
	}
}

// undecidedOf is every undecided condition of the grants, once.
func undecidedOf(grants []Grant) []string {
	var out []string
	for _, g := range grants {
		out = append(out, g.UndecidedConditions...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// A pattern that covers the target for certain leaves nothing undecided.
func TestVariableBesideACertainPattern(t *testing.T) {
	db := newDB(t)
	strong(t, db, user(t, db, "x-1"))
	u := user(t, db, "u", managed(t, db, "p", doc("2012-10-17", "Allow", "iam:CreateAccessKey", "Resource", acct+"user/x-"+team, acct+"user/x-1")))
	g := run(t, db).Evidence(u, "create_access_key")
	if len(g) != 1 || g[0].UndecidedConditions != nil {
		t.Errorf("grants = %+v, want one with nothing undecided", g)
	}
}

// A target that a Deny blocks leaves its variable out of the list.
func TestVariableOfABlockedTarget(t *testing.T) {
	db := newDB(t)
	strong(t, db, user(t, db, "x-1"))
	strong(t, db, user(t, db, "y"))
	u := user(t, db, "u",
		managed(t, db, "p", doc("2012-10-17", "Allow", "iam:CreateAccessKey", "Resource", acct+"user/x-"+team, acct+"user/y")),
		managed(t, db, "d", doc("", "Deny", "iam:CreateAccessKey", "Resource", acct+"user/x-1")))
	g := run(t, db).Evidence(u, "create_access_key")
	if len(g) != 1 || !slices.Equal(g[0].Targets, []string{acct + "user/y"}) || g[0].UndecidedConditions != nil {
		t.Errorf("grants = %+v, want y only, with nothing undecided", g)
	}
}

// No role exists: what a variable stands for is unknown, so the capability to
// attach a policy to any role stays listed, and an Allow for a name that can't be is not.
func TestVariableWithoutTargets(t *testing.T) {
	for pattern, want := range map[string][]string{team: {"Resource:" + team}, "x-" + team: nil} {
		db := newDB(t)
		u := user(t, db, "u", managed(t, db, "p", doc("2012-10-17", "Allow", "iam:AttachRolePolicy", "Resource", acct+"role/"+pattern)))
		g := run(t, db).Evidence(u, "attach_role_policy")
		if got := undecidedOf(g); !slices.Equal(got, want) || (len(g) == 0) != (want == nil) {
			t.Errorf("%s: grants = %+v, want undecided %q", pattern, g, want)
		}
	}
}

// A role named in a trust policy needs no identity policy, but a Deny that
// may apply is listed all the same.
func TestUndecidedDenyOnNamedTrust(t *testing.T) {
	db := newDB(t)
	r := strong(t, db, serviceRole(t, db, "x-1", trustAWS(acct+"user/u")))
	u := user(t, db, "u", managed(t, db, "p", doc("2012-10-17", "Deny", "sts:AssumeRole", "Resource", acct+"role/x-"+team)))
	g := run(t, db).Evidence(u, "assume_role")
	if len(g) != 1 || g[0].Targets[0] != r || !slices.Equal(g[0].UndecidedConditions, []string{"Deny Resource:" + team}) {
		t.Errorf("grants = %+v, want the trust grant with the Deny listed", g)
	}
}

// Resources of other services are not in the snapshot, and an action after
// the first needs none in particular: variables are read there too.
func TestVariablesOnOtherServices(t *testing.T) {
	const fn = "arn:aws:lambda:us-east-1:000000000000:function:"
	for _, c := range []struct {
		version, caller, element, pattern string
		open                              bool
		undecided                         []string
	}{
		{"2012-10-17", "user", "Resource", fn + team, true, []string{"Resource:" + team}},
		{"2012-10-17", "user", "Resource", "arn:aws:" + team + ":*", true, []string{"Resource:" + team}},
		{"2012-10-17", "user", "Resource", fn + "${aws:username}", true, nil},
		{"2012-10-17", "role", "Resource", fn + "${aws:username}", false, nil},
		{"2012-10-17", "role", "NotResource", fn + "${aws:username}", true, nil},
		{"2012-10-17", "user", "NotResource", fn + team, true, nil}, // whatever it is, other functions remain
		{"2008-10-17", "role", "Resource", fn + "${aws:username}", true, nil},
	} {
		check := func(field string, open bool, setup func(db *sql.DB) string) {
			db := newDB(t)
			policy := setup(db)
			var who string
			if c.caller == "user" {
				who = user(t, db, "u", policy)
			} else {
				who = role(t, db, "app", policy)
			}
			g := run(t, db).Evidence(who, field)
			if got := undecidedOf(g); (len(g) > 0) != open || !slices.Equal(got, c.undecided) {
				t.Errorf("%s: %s %s %s %s: open %v, undecided %q; want %v, %q", field, c.version, c.caller, c.element, c.pattern, len(g) > 0, got, open, c.undecided)
			}
		}
		check("editlambda", c.open, func(db *sql.DB) string {
			return managed(t, db, "p", doc(c.version, "Allow", "lambda:*", c.element, c.pattern))
		})
		check("passrole_createfunction", c.open, func(db *sql.DB) string {
			strong(t, db, serviceRole(t, db, "r", trusts(`"lambda.amazonaws.com"`)))
			var pass, rest map[string]any
			json.Unmarshal([]byte(allow("iam:PassRole", "*")), &pass)
			json.Unmarshal([]byte(doc(c.version, "Allow", "lambda:*", c.element, c.pattern)), &rest)
			rest["Statement"] = append(rest["Statement"].([]any), pass["Statement"].([]any)...)
			b, _ := json.Marshal(rest)
			return managed(t, db, "p", string(b))
		})
	}
}

// has_policy_arn_condition reads the list, and a variable named like the
// condition key is not that condition.
func TestVariableIsNotAPolicyARNCondition(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u", managed(t, db, "p", doc("2012-10-17", "Allow", "iam:AttachUserPolicy", "Resource", acct+"user/${iam:PolicyARN}")))
	f := escalation(t, run(t, db), u)["attach_user_policy_self"]
	if f["present"] != true || f["has_policy_arn_condition"] != false {
		t.Errorf("attach_user_policy_self = %v, want open without the condition", f)
	}
}

package iam

import (
	"context"
	"database/sql"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// actionsOf is the distinct actions of the grants, in order, without the
// NotAction label.
func actionsOf(grants []Grant) []string {
	var out []string
	for _, g := range grants {
		if a := strings.TrimSuffix(g.Action, " (NotAction)"); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func statement1(actions ...string) string {
	return `{"Statement":[{"Effect":"Allow","Action":["` + strings.Join(actions, `","`) + `"],"Resource":"*"}]}`
}

// withVersions gives u a managed policy whose old version allows everything,
// so that switching back to it (privesc2) gives more access.
func withVersions(t *testing.T, db *sql.DB, name, doc string) string {
	t.Helper()
	pol := managed(t, db, name, doc)
	exec(t, db, `INSERT INTO iam_policy_version VALUES (?1, 'v1', 0, ?2), (?1, 'v2', 1, ?3)`, pol, statement1("*"), doc)
	return pol
}

// Two paths that share a field: its evidence is the open path's grants or,
// with both open, those of the first path and then the second, none twice.
func TestSharedFieldKeepsBothPaths(t *testing.T) {
	for _, c := range []struct {
		name, field string
		actions     []string // allowed
		want        []string // in the evidence
	}{
		{"iam-001 only", "create_policy_version", []string{"iam:CreatePolicyVersion"}, []string{"iam:CreatePolicyVersion"}},
		{"privesc2 only", "create_policy_version", []string{"iam:SetDefaultPolicyVersion"}, []string{"iam:SetDefaultPolicyVersion"}},
		{"iam-001 and privesc2", "create_policy_version", []string{"iam:SetDefaultPolicyVersion", "iam:CreatePolicyVersion"},
			[]string{"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"}},
		{"lambda-001 only", "passrole_createfunction", []string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"},
			[]string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}},
		{"lambda-002 only", "passrole_createfunction", []string{"iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"},
			[]string{"iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"}},
		{"lambda-001 and lambda-002", "passrole_createfunction", []string{"iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping", "lambda:InvokeFunction"},
			[]string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction", "lambda:CreateEventSourceMapping"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t)
			u := user(t, db, "u", withVersions(t, db, "p", statement1(c.actions...)))
			strong(t, db, serviceRole(t, db, "r", trusts(`"lambda.amazonaws.com"`)))
			s := run(t, db)
			grants := s.Evidence(u, c.field)
			if got := actionsOf(grants); !slices.Equal(got, c.want) || len(grants) != len(c.want) {
				t.Errorf("got %+v, want one grant each of %q", grants, c.want)
			}
			// the observation says the same
			var inObs []string
			list, _ := escalation(t, s, u)[c.field]["granted_by"].([]any)
			for _, g := range list {
				inObs = append(inObs, g.(map[string]any)["action"].(string))
			}
			if !slices.Equal(inObs, c.want) {
				t.Errorf("granted_by has %q, want %q", inObs, c.want)
			}
		})
	}
}

// For every field in paths.json that paths share, a principal with all of
// them open has every grant that each path gives alone. A path added later is
// checked too; if this snapshot doesn't open it, the test says so.
func TestNoSharedFieldLosesGrants(t *testing.T) {
	paths, err := Paths()
	if err != nil {
		t.Fatal(err)
	}
	sharing := map[string][]Path{}
	var actions []string
	services := map[string]bool{}
	for _, p := range paths {
		sharing[p.Field] = append(sharing[p.Field], p)
		if p.Also != nil && p.Also.Field != "" && p.Also.Field != p.Field {
			sharing[p.Also.Field] = append(sharing[p.Also.Field], p)
		}
		actions = append(actions, p.Actions...)
		if p.Service != "" {
			services[p.Service] = true
		}
	}
	db := newDB(t)
	u := user(t, db, "u", withVersions(t, db, "p", statement1(actions...))) // each action by name: not an admin
	user(t, db, "other")
	grp := acct + "group/g"
	exec(t, db, `INSERT INTO iam_group (arn, name) VALUES (?, 'g')`, grp)
	exec(t, db, `UPDATE iam_user SET groups = json_array(json_object('Arn', ?)) WHERE arn = ?`, grp, u)
	serviceRole(t, db, "open", trustAWS("*"))
	for s := range services {
		serviceRole(t, db, "for-"+s, trusts(`"`+s+`"`))
	}
	evidence := func(field string, paths ...Path) []Grant {
		s, err := Transform(context.Background(), db, Options{Paths: paths})
		if err != nil {
			t.Fatal(err)
		}
		return s.Evidence(u, field)
	}
	shared := 0
	for field, ps := range sharing {
		if len(ps) < 2 {
			continue
		}
		shared++
		all := evidence(field, ps...)
		for _, p := range ps {
			alone := evidence(field, p)
			if len(alone) == 0 {
				t.Errorf("%s: this snapshot doesn't open %s: add what it needs", field, p.PathfindingID)
			}
			for _, g := range alone {
				if !slices.ContainsFunc(all, func(x Grant) bool { return reflect.DeepEqual(x, g) }) {
					t.Errorf("%s: %s's grant of %s is lost when every path is open", field, p.PathfindingID, g.Action)
				}
			}
		}
	}
	if shared == 0 {
		t.Error("no field is shared: this test checks nothing")
	}
	t.Logf("%d shared fields", shared)
}

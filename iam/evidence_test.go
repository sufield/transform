package iam

import (
	"io"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Match and StatementIndex, for a normal action and for sts:AssumeRole through
// an identity policy. The first statement never covers the action.
func TestMatch(t *testing.T) {
	for _, c := range []struct {
		name, covers string // %s: the service, %a: the rest of the action
		want         string // "": no grant
	}{
		{"named", `"Action":"%s:%a"`, "named"},
		{"named in another case, twice", `"Action":["%S:%a","%s:%a","s3:*"]`, "named"},
		{"star", `"Action":"%s:*"`, "wildcard"},
		{"question mark", `"Action":["?%a","%s:?%b"]`, "wildcard"},
		{"named, then a wildcard", `"Action":["%s:%a","%s:*"]`, "wildcard"},
		{"a wildcard, then named", `"Action":["*:%a","%s:%a"]`, "wildcard"},
		{"NotAction", `"NotAction":["s3:*","%s:%aX"]`, "not_action"},
		{"NotAction lists it", `"NotAction":["s3:*","%S:%a"]`, ""},
		{"NotAction lists it by a wildcard", `"NotAction":"%s:*"`, ""},
	} {
		for field, action := range map[string]string{"create_access_key": "iam:CreateAccessKey", "assume_role": "sts:AssumeRole"} {
			t.Run(c.name+" "+field, func(t *testing.T) {
				service, name, _ := strings.Cut(action, ":")
				covers := strings.NewReplacer("%s", service, "%S", strings.ToUpper(service), "%a", name, "%b", name[1:]).Replace(c.covers)
				db := newDB(t)
				pol := managed(t, db, "p", `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"},{"Effect":"Allow",`+covers+`,"Resource":"*"}]}`)
				u := user(t, db, "u", pol)
				strong(t, db, user(t, db, "victim"))
				strong(t, db, serviceRole(t, db, "r", trustAWS("*")))
				var got []Grant
				for _, g := range run(t, db).Evidence(u, field) {
					if g.Policy == pol {
						got = append(got, g)
					}
				}
				if c.want == "" {
					if got != nil {
						t.Errorf("got %+v, want no grant", got)
					}
				} else if len(got) != 1 || got[0].Match != c.want || got[0].StatementIndex != 1 {
					t.Errorf("got %+v, want one grant from statement 1, %s", got, c.want)
				}
			})
		}
	}
}

// A trust policy's grant says how the trust statement covers sts:AssumeRole.
func TestTrustMatch(t *testing.T) {
	db := newDB(t)
	u := user(t, db, "u")
	want := map[string]string{}
	for name, c := range map[string][2]string{
		"plain": {`"Action":"sts:AssumeRole"`, "named"},
		"star":  {`"Action":["sts:AssumeRole","sts:*"]`, "wildcard"},
		"not":   {`"NotAction":"sts:TagSession"`, "not_action"},
	} {
		arn := strong(t, db, serviceRole(t, db, name, `{"Statement":[{"Effect":"Allow","Action":"sts:TagSession","Principal":{"AWS":"`+u+`"}},{"Effect":"Allow",`+c[0]+`,"Principal":{"AWS":"`+u+`"}}]}`))
		want["trust:"+arn] = c[1]
	}
	got := map[string]string{}
	for _, g := range run(t, db).Evidence(u, "assume_role") {
		got[g.Policy] = g.Match
		if g.StatementIndex != 1 {
			t.Errorf("%s: statement %d, want 1", g.Policy, g.StatementIndex)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Two statements may share a Sid: the index tells them apart.
func TestSameSid(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p", `{"Statement":[{"Sid":"A","Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"},
		{"Sid":"B","Effect":"Allow","Action":"s3:GetObject","Resource":"*"},{"Sid":"A","Effect":"Allow","Action":"iam:Create*","Resource":"*"}]}`)
	u := user(t, db, "u", pol)
	strong(t, db, user(t, db, "victim"))
	g := run(t, db).Evidence(u, "create_access_key")
	if len(g) != 2 || g[0].Statement != "A" || g[1].Statement != "A" || g[0].StatementIndex != 0 || g[1].StatementIndex != 2 ||
		g[0].Match != "named" || g[1].Match != "wildcard" {
		t.Errorf("got %+v, want statements 0 (named) and 2 (wildcard)", g)
	}
}

// The new fields are for libraries, not for Stave: granted_by keeps its keys.
func TestObservationHasNoNewFields(t *testing.T) {
	db := newDB(t)
	user(t, db, "u", managed(t, db, "p", `{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`))
	user(t, db, "victim")
	r, err := run(t, db).Reader()
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	low := strings.ToLower(string(b))
	if !strings.Contains(low, `"granted_by"`) || strings.Contains(low, `"match"`) || strings.Contains(low, `"statementindex"`) || strings.Contains(low, `"statement_index"`) {
		t.Errorf("granted_by is missing or has a new key: %s", b)
	}
}

// A snapshot stored plain and URL-encoded gives the same grants and the same
// documents, under the names the grants use, as captured.
func TestDocument(t *testing.T) {
	const odd = `"Resource":"*","Condition":{"StringLike":{"aws:PrincipalTag/team":["José + 100% \"ops\"","日本 %41"]}}`
	managedDoc := `{ "Version":"2012-10-17",` + "\n" + ` "Statement":[{"Sid":"Z","Effect":"Allow","Action":"iam:CreateAccessKey",` + odd + `}], "Id":"a" }`
	inlineDoc := `{"Statement":{"Effect":"Allow","NotAction":"s3:*",` + odd + `},"Id":"b + c"}`
	trustDoc := strings.Replace(trustAWS("*"), `{"Statement"`, `{"Id":"é + ü","Statement"`, 1)
	build := func(encode func(string) string) *Snapshot {
		db := newDB(t)
		u := user(t, db, "u", managed(t, db, "p", encode(managedDoc)))
		user(t, db, "victim")
		grp := acct + "group/g"
		exec(t, db, `INSERT INTO iam_group (arn, name, inline_policies) VALUES (?, 'g', json_array(json_object('PolicyName', 'in', 'PolicyDocument', ?)))`, grp, encode(inlineDoc))
		exec(t, db, `UPDATE iam_user SET groups = json_array(json_object('Arn', ?)), inline_policies = json_array(json_object('PolicyName', 'my + é', 'PolicyDocument', ?)) WHERE arn = ?`, grp, encode(inlineDoc), u)
		serviceRole(t, db, "r", encode(trustDoc))
		return run(t, db)
	}
	want := map[string]string{
		acct + "policy/p":                  managedDoc,
		"inline:" + acct + "user/u:my + é": inlineDoc,
		"inline:" + acct + "group/g:in":    inlineDoc,
		"trust:" + acct + "role/r":         trustDoc,
	}
	plain := build(func(s string) string { return s })
	grants, err := plain.Grants()
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, g := range grants {
		named[g.Policy] = true
	}
	if got := slices.Sorted(maps.Keys(named)); !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
		t.Fatalf("the grants name %q", got)
	}
	for name, s := range map[string]*Snapshot{
		"plain":        plain,
		"space as +":   build(url.QueryEscape),
		"space as %20": build(func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }),
	} {
		if got, err := s.Grants(); err != nil || !reflect.DeepEqual(got, grants) {
			t.Errorf("%s: grants\n got %+v, %v\nwant %+v", name, got, err, grants)
		}
		for policy, doc := range want {
			if got, ok := s.Document(policy); !ok || string(got) != doc {
				t.Errorf("%s: %s\n got %s, %v\nwant %s", name, policy, got, ok, doc)
			}
		}
		if got, ok := s.Document(acct + "policy/none"); ok || got != nil {
			t.Errorf("%s: a policy not in the snapshot: %s, %v", name, got, ok)
		}
	}
	// a caller that changes what it got doesn't change the snapshot
	first, _ := plain.Document(acct + "policy/p")
	first[0] = 'x'
	if again, _ := plain.Document(acct + "policy/p"); string(again) != managedDoc {
		t.Errorf("a caller changed the snapshot's document: %s", again)
	}
}

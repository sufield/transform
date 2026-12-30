package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	_ "modernc.org/sqlite" // pure Go: transform's tests need no cgo
)

const acct = "arn:aws:iam::000000000000:"

// newDB builds a snapshot in memory with the layout in Tables.
func newDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for table, cols := range Tables {
		if table == "_snapshot_meta" {
			continue
		}
		exec(t, db, "CREATE TABLE "+table+" ("+strings.Join(cols, " TEXT, ")+" TEXT)")
	}
	exec(t, db, MetaDDL("main"))
	exec(t, db, `INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-23T00:00:00Z', '000000000000', 'test', ?)`, SchemaVersion)
	return db
}

func exec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func user(t *testing.T, db *sql.DB, name string, attached ...string) string {
	arn := acct + "user/" + name
	a, _ := json.Marshal(attached)
	exec(t, db, `INSERT INTO iam_user (arn, name, groups, attached_policy_arns) VALUES (?, ?, '[]', ?)`, arn, name, string(a))
	return arn
}

// strong gives a user, role or group a permission that nobody else in the tests
// has, so that taking it over is an escalation.
func strong(t *testing.T, db *sql.DB, arn string) string {
	t.Helper()
	kind, _, _ := strings.Cut(strings.TrimPrefix(arn, acct), "/")
	exec(t, db, `UPDATE iam_`+kind+` SET inline_policies = json_array(json_object('PolicyName', 'strong', 'PolicyDocument', ?)) WHERE arn = ?`, allow("*", "arn:aws:s3:::secret/*"), arn)
	return arn
}

func managed(t *testing.T, db *sql.DB, name, doc string) string {
	arn := acct + "policy/" + name
	exec(t, db, `INSERT INTO iam_policy VALUES (?, ?, ?)`, arn, name, doc)
	return arn
}

// run transforms db, and checks that it opens the same paths in every partition.
func run(t *testing.T, db *sql.DB) *Snapshot {
	t.Helper()
	s, err := Transform(context.Background(), db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	samePathsElsewhere(t, db, s)
	return s
}

func TestCreateAccessKeyOpenOnStarResource(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p4", `{"Statement":[{"Action":"iam:CreateAccessKey","Effect":"Allow","Resource":"*"}]}`)
	attacker := user(t, db, "attacker", pol)
	other := strong(t, db, user(t, db, "other"))

	s := run(t, db)
	g := s.Evidence(attacker, "create_access_key")
	if len(g) != 1 {
		t.Fatalf("grants = %+v, want one", g)
	}
	if g[0].Policy != pol || g[0].Statement != "#0" || g[0].Action != "iam:CreateAccessKey" {
		t.Errorf("grant = %+v", g[0])
	}
	if !slices.Equal(g[0].Targets, []string{other}) {
		t.Errorf("targets = %v, want the other user only", g[0].Targets)
	}
	if s.Evidence(other, "create_access_key") != nil {
		t.Error("user without the permission is open")
	}
}

func TestWildcardActionAndScopedResource(t *testing.T) {
	db := newDB(t)
	victim := acct + "user/victim"
	pol := managed(t, db, "p", `{"Statement":{"Sid":"s1","Action":["iam:Create*"],"Effect":"Allow","Resource":"`+victim+`"}}`)
	attacker := user(t, db, "attacker", pol)
	strong(t, db, user(t, db, "victim"))

	g := run(t, db).Evidence(attacker, "create_access_key")
	if len(g) != 1 || g[0].Statement != "s1" || !slices.Equal(g[0].Targets, []string{victim}) {
		t.Fatalf("grants = %+v, want s1 reaching only the victim", g)
	}
}

func TestResourceReachingNoUserStaysClosed(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p", `{"Statement":[{"Action":"iam:CreateAccessKey","Effect":"Allow","Resource":"arn:aws:s3:::bucket"}]}`)
	attacker := user(t, db, "attacker", pol)
	strong(t, db, user(t, db, "victim"))
	if g := run(t, db).Evidence(attacker, "create_access_key"); g != nil {
		t.Fatalf("grants = %+v, want none", g)
	}
}

func TestConditionKeptAndListed(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p", `{"Statement":[{"Action":"iam:CreateAccessKey","Effect":"Allow","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]}`)
	attacker := user(t, db, "attacker", pol)
	strong(t, db, user(t, db, "victim"))
	g := run(t, db).Evidence(attacker, "create_access_key")
	if len(g) != 1 || !slices.Equal(g[0].UndecidedConditions, []string{"Bool:aws:MultiFactorAuthPresent"}) {
		t.Fatalf("grants = %+v, want one with the condition listed", g)
	}
}

func TestInlinePolicyJoinedInSQL(t *testing.T) {
	db := newDB(t)
	arn := acct + "user/inl"
	exec(t, db, `INSERT INTO iam_user (arn, name, inline_policies) VALUES (?, 'inl', ?)`, arn,
		`[{"PolicyName":"keys","PolicyDocument":{"Statement":[{"Action":"iam:CreateAccessKey","Effect":"Allow","Resource":"*"}]}}]`)
	strong(t, db, user(t, db, "victim"))
	g := run(t, db).Evidence(arn, "create_access_key")
	if len(g) != 1 || g[0].Policy != "inline:"+arn+":keys" {
		t.Fatalf("grants = %+v, want the inline policy", g)
	}
}

func TestMissingAttachedPolicyIsAnError(t *testing.T) {
	db := newDB(t)
	user(t, db, "u", acct+"policy/absent")
	if _, err := Transform(context.Background(), db, Options{}); err == nil || !strings.Contains(err.Error(), "not in snapshot") {
		t.Fatalf("err = %v, want missing policy", err)
	}
}

func TestSchemaVersionChecked(t *testing.T) {
	db := newDB(t)
	exec(t, db, `UPDATE _snapshot_meta SET schema_version = 99`)
	if _, err := Transform(context.Background(), db, Options{}); err == nil {
		t.Fatal("want a schema version error")
	}
}

func TestReaderWritesObsEnvelope(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p4", `{"Statement":[{"Action":"iam:CreateAccessKey","Effect":"Allow","Resource":"*"}]}`)
	attacker := user(t, db, "attacker", pol)
	strong(t, db, user(t, db, "victim"))
	exec(t, db, `INSERT INTO iam_role (arn, name, assume_role_policy) VALUES (?, 'r', '{"Statement":[]}')`, acct+"role/r")
	r, err := run(t, db).Reader()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	var obs struct {
		SchemaVersion string `json:"schema_version"`
		CapturedAt    string `json:"captured_at"`
		Assets        []struct {
			ID         string `json:"id"`
			Type       string `json:"type"`
			Properties struct {
				Identity struct {
					Kind       string                     `json:"kind"`
					Escalation map[string]json.RawMessage `json:"escalation"`
				} `json:"identity"`
			} `json:"properties"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &obs); err != nil {
		t.Fatal(err)
	}
	if obs.SchemaVersion != "obs.v0.1" || obs.CapturedAt != "2026-12-23T00:00:00Z" || len(obs.Assets) != 3 {
		t.Fatalf("envelope = %s", b)
	}
	for _, a := range obs.Assets {
		var f struct{ Present bool }
		json.Unmarshal(a.Properties.Identity.Escalation["create_access_key"], &f)
		want := a.ID == attacker
		if f.Present != want || a.Type != "aws_iam_"+a.Properties.Identity.Kind {
			t.Errorf("%s: present=%v type=%s kind=%s", a.ID, f.Present, a.Type, a.Properties.Identity.Kind)
		}
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"*", "anything", true}, {"iam:create*", "iam:createaccesskey", true},
		{"iam:?reate*", "iam:createaccesskey", true}, {"iam:create", "iam:createaccesskey", false},
		{"a*b*c", "aXbYc", true}, {"a*b*c", "aXbY", false}, {"", "", true},
	} {
		if got := glob(c.p, c.s); got != c.want {
			t.Errorf("glob(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

// generated_by carries only keys Stave's obs.v0.1 schema allows: it rejects
// any other.
func TestGeneratedByKeys(t *testing.T) {
	db := newDB(t)
	s, err := Transform(context.Background(), db, Options{ToolVersion: "1.2.3", CollectedBy: acct + "user/collector"})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.Reader()
	b, _ := io.ReadAll(r)
	var env struct {
		GeneratedBy map[string]any `json:"generated_by"`
	}
	json.Unmarshal(b, &env)
	allowed := map[string]bool{"provider": true, "provider_version": true, "source_type": true, "tool": true, "tool_version": true, "collected_by": true}
	for k := range env.GeneratedBy {
		if !allowed[k] {
			t.Errorf("generated_by.%s: Stave rejects it", k)
		}
	}
	if env.GeneratedBy["tool_version"] != "1.2.3" {
		t.Errorf("tool_version = %v, want 1.2.3", env.GeneratedBy["tool_version"])
	}
	if env.GeneratedBy["collected_by"] != acct+"user/collector" {
		t.Errorf("collected_by = %v, want the collector", env.GeneratedBy["collected_by"])
	}
}

// Grants names each open field's controls: the path's own and its Also's,
// on the same field or on a second one, sorted.
func TestGrants(t *testing.T) {
	db := newDB(t)
	pol := managed(t, db, "p", `{"Statement":[{"Sid":"S","Action":["iam:AttachUserPolicy","iam:CreateAccessKey"],"Effect":"Allow","Resource":"*"}]}`)
	b, a := user(t, db, "b", pol), user(t, db, "a", pol)
	list := func(opt Options) (got []string) {
		s, err := Transform(context.Background(), db, opt)
		if err != nil {
			t.Fatal(err)
		}
		grants, err := s.Grants()
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range grants {
			if g.Policy != pol || g.Statement != "S" {
				t.Errorf("grant without its statement: %+v", g)
			}
			got = append(got, g.AssetID+" "+g.Control+" "+g.Action)
		}
		return got
	}

	const ctl = " CTL.IAM.ESCALATE."
	var want []string
	for _, u := range []string{a, b} {
		want = append(want,
			u+ctl+"ATTACHUSERPOLICY.001 iam:AttachUserPolicy",
			u+ctl+"ATTACHUSERPOLICY.NOCONDITION.001 iam:AttachUserPolicy",
			u+ctl+"CREATEACCESSKEY.001 iam:CreateAccessKey")
	}
	// Other catalog paths may use the same actions; compare only these controls.
	got := slices.DeleteFunc(list(Options{}), func(s string) bool { return !slices.Contains(want, s) })
	if !slices.Equal(got, want) {
		t.Errorf("grants:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Options.Paths replaces the embedded catalog here too.
	custom := []Path{{Actions: []string{"iam:CreateAccessKey"}, Target: "other_user", Field: "f", Control: "X.2",
		Also: &Also{Control: "X.1", Field: "g", Target: "other_user"}}}
	want = []string{a + " X.2 iam:CreateAccessKey", a + " X.1 iam:CreateAccessKey", b + " X.2 iam:CreateAccessKey", b + " X.1 iam:CreateAccessKey"}
	if got := list(Options{Paths: custom}); !slices.Equal(got, want) {
		t.Errorf("custom paths: %q, want %q", got, want)
	}
}

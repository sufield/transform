package ec2

import (
	"database/sql"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/transform"
	_ "modernc.org/sqlite" // pure Go: transform's tests need no cgo
)

const (
	interfaces = `[{"NetworkInterfaceId":"eni-1"}]`
	metadata   = `{"HttpEndpoint":"enabled","HttpTokens":"required"}`
)

func arn(id string) string { return "arn:aws:ec2:us-east-1:111122223333:instance/" + id }

func newDB(t *testing.T, ids ...string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	exec(t, db, "CREATE TABLE ec2_instance ("+strings.Join(Tables["ec2_instance"], " TEXT, ")+" TEXT)")
	exec(t, db, MetaDDL("main"))
	exec(t, db, `INSERT INTO _snapshot_meta VALUES ('2026-12-26T00:00:00Z', '111122223333', 'test', ?)`, SchemaVersion)
	for _, id := range ids {
		exec(t, db, `INSERT INTO ec2_instance VALUES (?, ?, '111122223333', 'us-east-1', 'running', NULL, ?, ?, 'arn:aws:iam::111122223333:instance-profile/web')`,
			id, arn(id), interfaces, metadata)
	}
	return db
}

func exec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func output(t *testing.T, db *sql.DB) []byte {
	t.Helper()
	s, err := Transform(t.Context(), db, Options{ToolVersion: "1", CollectedBy: "me"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Reader()
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The same instances give the same bytes, whatever order they were stored in.
func TestSameBytes(t *testing.T) {
	a, b := newDB(t, "i-1", "i-2", "i-3"), newDB(t, "i-3", "i-1", "i-2")
	want := output(t, a)
	if got := output(t, a); string(got) != string(want) {
		t.Errorf("second run differs:\n%s\n%s", got, want)
	}
	if got := output(t, b); string(got) != string(want) {
		t.Errorf("insertion order changes the output:\n%s\n%s", got, want)
	}
}

// No instances is an empty list, not null, and a complete answer.
func TestNoInstances(t *testing.T) {
	db := newDB(t)
	out := output(t, db)
	if !strings.Contains(string(out), `"assets":[]`) {
		t.Errorf("output %s", out)
	}
	if err := CheckOutput(t.Context(), db, out); err != nil {
		t.Error(err)
	}
}

// Rows whose public address or identity cannot be read are never guessed.
func TestUnreadableRows(t *testing.T) {
	for set, code := range map[string]string{
		`network_interfaces = NULL`:      "E_NETWORK_INTERFACES_UNKNOWN",
		`network_interfaces = 'x'`:       "E_NETWORK_INTERFACES_UNKNOWN",
		`network_interfaces = '{}'`:      "E_NETWORK_INTERFACES_UNKNOWN",
		`network_interfaces = '["eni"]'`: "E_NETWORK_INTERFACES_UNKNOWN",
		`network_interfaces = '[{"association":{"public_ip":"203.0.113.1"}}]'`: "E_NETWORK_INTERFACES_UNKNOWN",
		`metadata_options = 'x'`:  "E_HTTP_TOKENS_UNKNOWN",
		`metadata_options = '[]'`: "E_HTTP_ENDPOINT_UNKNOWN",
		`arn = NULL`:              "E_INSTANCE_ID",
		`region = 'eu-west-1'`:    "E_INSTANCE_ID",
	} {
		db := newDB(t, "i-1", "i-2")
		exec(t, db, `UPDATE ec2_instance SET `+set+` WHERE instance_id = 'i-2'`)
		_, err := Transform(t.Context(), db, Options{})
		if transform.ExitCode(err) != transform.ExitInputError || !strings.Contains(err.Error(), "i-2") || !strings.Contains(err.Error(), code) {
			t.Errorf("%s: want input error %s naming i-2, got %v", set, code, err)
		}
	}
	if _, err := Transform(t.Context(), newDB(t, "i-1", "i-1"), Options{}); err == nil || !strings.Contains(err.Error(), "E_INSTANCE_TWICE") {
		t.Errorf("an instance stored twice: %v", err)
	}
}

func TestCheckOutputFindsFaults(t *testing.T) {
	db := newDB(t, "i-1", "i-2", "i-gone")
	exec(t, db, `UPDATE ec2_instance SET state = 'terminated' WHERE instance_id = 'i-gone'`)
	err := CheckOutput(t.Context(), db, []byte(`{"assets":[{"id":"`+arn("i-1")+`"},{"id":"`+arn("i-1")+`"},{"id":"`+arn("i-gone")+`"},{}]}`))
	if transform.ExitCode(err) != transform.ExitInternal {
		t.Fatalf("want an output ContractError, got %v", err)
	}
	for _, want := range []string{"i-1 appears 2 times", "i-2 appears 0 times", "i-gone is not", "(no id) is not"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
	if err := CheckOutput(t.Context(), db, []byte(`x`)); transform.ExitCode(err) != transform.ExitInternal {
		t.Errorf("not JSON: %v", err)
	}
}

// Captured copies every column in Tables, the profile ARN included, with
// JSON text as JSON values and text that is not JSON as a string.
func TestCaptured(t *testing.T) {
	db := newDB(t, "i-2", "i-1")
	exec(t, db, `UPDATE ec2_instance SET metadata_options = 'x' WHERE instance_id = 'i-2'`)
	b, err := Captured(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string][]map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for table, cols := range Tables {
		var got []string
		for c := range doc[table][0] {
			got = append(got, c)
		}
		slices.Sort(got)
		if want := slices.Sorted(slices.Values(cols)); !slices.Equal(got, want) {
			t.Errorf("%s: columns %v, want %v", table, got, want)
		}
	}
	first, second := doc["ec2_instance"][0], doc["ec2_instance"][1]
	if first["instance_id"] != "i-1" || first["instance_profile_arn"] != "arn:aws:iam::111122223333:instance-profile/web" || first["public_ip"] != nil {
		t.Errorf("first row %v", first)
	}
	if m, ok := first["metadata_options"].(map[string]any); !ok || m["HttpTokens"] != "required" {
		t.Errorf("metadata_options %v", first["metadata_options"])
	}
	if second["metadata_options"] != "x" {
		t.Errorf("bad JSON text must stay a string: %v", second["metadata_options"])
	}
}

func TestCheckSchema(t *testing.T) {
	for change, want := range map[string]string{
		`UPDATE _snapshot_meta SET schema_version = 99`:             "schema version 99",
		`UPDATE _snapshot_meta SET captured_at = 'yesterday'`:       "captured_at",
		`DELETE FROM _snapshot_meta`:                                "metadata",
		`DROP TABLE ec2_instance`:                                   "ec2_instance",
		`ALTER TABLE ec2_instance DROP COLUMN instance_profile_arn`: "instance_profile_arn",
	} {
		db := newDB(t)
		exec(t, db, change)
		if _, err := CheckSchema(t.Context(), db); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", change, want, err)
		}
	}
}

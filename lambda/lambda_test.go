package lambda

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
	urlNone = `{"AuthType":"NONE","InvokeMode":"BUFFERED"}`
	urlIAM  = `{"AuthType":"AWS_IAM","InvokeMode":"BUFFERED"}`

	// The properties of a function: its URL is open, needs a signature, or isn't there.
	open   = `{"compute":{"function_url":{"auth_type_none":true,"configured":true},"kind":"function"}}`
	signed = `{"compute":{"function_url":{"auth_type_none":false,"configured":true},"kind":"function"}}`
	noURL  = `{"compute":{"function_url":{"configured":false},"kind":"function"}}`
)

func arn(name string) string { return "arn:aws:lambda:us-east-1:111122223333:function:" + name }

// newDB holds one function for each name, without a URL, a policy or an alias.
func newDB(t *testing.T, names ...string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	exec(t, db, "CREATE TABLE lambda_function ("+strings.Join(Tables["lambda_function"], ", ")+")")
	exec(t, db, "CREATE TABLE lambda_alias ("+strings.Join(Tables["lambda_alias"], ", ")+")")
	exec(t, db, MetaDDL("main"))
	exec(t, db, `INSERT INTO _snapshot_meta VALUES ('2026-12-28T00:00:00Z', '111122223333', 'test', ?)`, SchemaVersion)
	for _, name := range names {
		exec(t, db, `INSERT INTO lambda_function VALUES (?, ?, '111122223333', 'us-east-1', NULL, NULL)`, name, arn(name))
	}
	return db
}

func addAlias(t *testing.T, db *sql.DB, function, name string, url, policy any) {
	t.Helper()
	exec(t, db, `INSERT INTO lambda_alias VALUES (?, ?, ?, '111122223333', 'us-east-1', ?, ?)`, name, function, arn(function)+":"+name, url, policy)
}

func exec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func run(t *testing.T, db *sql.DB) *Snapshot {
	t.Helper()
	s, err := Transform(t.Context(), db, Options{ToolVersion: "1", CollectedBy: "me"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func output(t *testing.T, db *sql.DB) []byte {
	t.Helper()
	r, err := run(t, db).Reader()
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// properties returns the properties of the only function in db, keys sorted.
func properties(t *testing.T, db *sql.DB) string {
	t.Helper()
	var doc struct{ Assets []struct{ Properties any } }
	b := output(t, db)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Assets) != 1 {
		t.Fatalf("want one function: %s", b)
	}
	p, err := json.Marshal(doc.Assets[0].Properties)
	if err != nil {
		t.Fatal(err)
	}
	return string(p)
}

// The same functions give the same bytes, whatever order they were stored in.
func TestSameBytes(t *testing.T) {
	a, b := newDB(t, "f-1", "f-2", "f-3"), newDB(t, "f-3", "f-1", "f-2")
	want := output(t, a)
	if got := output(t, a); string(got) != string(want) {
		t.Errorf("second run differs:\n%s\n%s", got, want)
	}
	if got := output(t, b); string(got) != string(want) {
		t.Errorf("insertion order changes the output:\n%s\n%s", got, want)
	}
}

// No functions is an empty list, not null, and a complete answer.
func TestNoFunctions(t *testing.T) {
	db := newDB(t)
	out := output(t, db)
	if !strings.Contains(string(out), `"assets":[]`) {
		t.Errorf("output %s", out)
	}
	if err := CheckOutput(t.Context(), db, out); err != nil {
		t.Error(err)
	}
}

// The three fields, for the URL of the function and for that of an alias. Only
// the AuthType decides, never the policy.
func TestFields(t *testing.T) {
	everyone := policy(first, second)
	for _, c := range []struct {
		name                    string
		function, policy, alias any
		want                    string
		urls                    []URL
	}{
		{"no URL", nil, nil, nil, noURL, nil},
		{"no URL, open policy", nil, everyone, nil, noURL, nil},
		{"NONE", urlNone, everyone, nil, open, []URL{{"", "NONE", Open}}},
		{"NONE, no policy", urlNone, nil, nil, open, []URL{{"", "NONE", NotOpen}}},
		{"AWS_IAM, no policy", urlIAM, nil, nil, signed, []URL{{"", "AWS_IAM", NotOpen}}},
		// the fix leaves the policy: it says who gets in if NONE comes back
		{"AWS_IAM, open policy", urlIAM, everyone, nil, signed, []URL{{"", "AWS_IAM", Open}}},
		{"only an alias, NONE", nil, nil, urlNone, open, []URL{{"prod", "NONE", NotOpen}}},
		{"only an alias, AWS_IAM", nil, nil, urlIAM, signed, []URL{{"prod", "AWS_IAM", NotOpen}}},
		{"an alias is open, the function is not", urlIAM, nil, urlNone, open, []URL{{"", "AWS_IAM", NotOpen}, {"prod", "NONE", NotOpen}}},
		{"the function is open, an alias is not", urlNone, nil, urlIAM, open, []URL{{"", "NONE", NotOpen}, {"prod", "AWS_IAM", NotOpen}}},
	} {
		db := newDB(t, "f")
		exec(t, db, `UPDATE lambda_function SET url_config = ?, policy = ?`, c.function, c.policy)
		addAlias(t, db, "f", "beta", nil, nil) // an alias without a URL changes nothing
		if c.alias != nil {
			addAlias(t, db, "f", "prod", c.alias, nil)
		}
		if got := properties(t, db); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		if got := run(t, db).URLs(arn("f")); !slices.Equal(got, c.urls) {
			t.Errorf("%s: URLs %v, want %v", c.name, got, c.urls)
		}
		if err := CheckOutput(t.Context(), db, output(t, db)); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// Each alias belongs to its own function, also where names begin alike.
func TestTwoFunctions(t *testing.T) {
	db := newDB(t, "f", "f-2")
	addAlias(t, db, "f-2", "prod", urlNone, nil)
	s := run(t, db)
	if a, b := s.URLs(arn("f")), s.URLs(arn("f-2")); len(a) != 0 || !slices.Equal(b, []URL{{"prod", "NONE", NotOpen}}) {
		t.Errorf("f %v, f-2 %v", a, b)
	}
}

func TestPartitions(t *testing.T) {
	for partition, region := range map[string]string{"aws": "eu-west-1", "aws-us-gov": "us-gov-west-1", "aws-cn": "cn-north-1"} {
		there := strings.NewReplacer("arn:aws:", "arn:"+partition+":", "us-east-1", region).Replace
		for _, c := range []struct {
			url, policy any
			want        string
			access      Access
		}{
			{urlNone, there(policy(first, second)), open, Open},
			{urlNone, there(policy(first)), open, NotCertain},
			{urlIAM, nil, signed, NotOpen},
		} {
			db := newDB(t, "f")
			exec(t, db, `UPDATE lambda_function SET arn = ?, region = ?, url_config = ?, policy = ?`, there(arn("f")), region, c.url, c.policy)
			exec(t, db, `INSERT INTO lambda_alias VALUES ('prod', 'f', ?, '111122223333', ?, ?, ?)`, there(arn("f"))+":prod", region, urlIAM, nil)
			if got := properties(t, db); got != c.want {
				t.Errorf("%s: %s, want %s", partition, got, c.want)
			}
			if got := run(t, db).URLs(there(arn("f"))); len(got) != 2 || got[0].Access != c.access {
				t.Errorf("%s: URLs %v, want %s", partition, got, c.access)
			}
			if err := CheckOutput(t.Context(), db, output(t, db)); err != nil {
				t.Error(err)
			}
		}
	}
}

// Nothing missing or unknown is guessed or read as safe.
func TestUnreadableRows(t *testing.T) {
	for _, table := range []string{"lambda_function", "lambda_alias"} {
		id := map[string]string{"lambda_function": "E_FUNCTION_ID", "lambda_alias": "E_ALIAS_ID"}[table]
		column := map[string]string{"lambda_function": "arn", "lambda_alias": "alias_arn"}[table]
		for set, code := range map[string]string{
			`name = NULL`:                           id,
			`name = ''`:                             id,
			`name = 'other'`:                        id,
			column + ` = NULL`:                      id,
			column + ` = 'arn:aws:lambda:x'`:        id,
			`region = NULL`:                         id,
			`region = 'eu-west-1'`:                  id,
			`account_id = '1'`:                      id,
			`account_id = NULL`:                     id,
			`url_config = ''`:                       "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = 'null'`:                   "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = 'x'`:                      "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = '{}'`:                     "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = '[]'`:                     "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = '{"AuthType":null}'`:      "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = '{"AuthType":""}'`:        "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = '{"AuthType":"none"}'`:    "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = '{"AuthType":"COGNITO"}'`: "E_URL_AUTH_TYPE_UNKNOWN",
			`url_config = '{"AuthType":["NONE"]}'`:  "E_URL_AUTH_TYPE_UNKNOWN",
			`policy = ''`:                           "E_POLICY_DOCUMENT_INVALID",
			`policy = 'x'`:                          "E_POLICY_DOCUMENT_INVALID",
			`policy = '{"Statment":[]}'`:            "E_POLICY_DOCUMENT_INVALID",
			`policy = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"lambda:*"}]}'`: "E_STATEMENT_NO_RESOURCE",
		} {
			db := newDB(t, "f-1", "f-2")
			addAlias(t, db, "f-1", "a-1", nil, nil)
			addAlias(t, db, "f-2", "a-2", nil, nil)
			if table == "lambda_function" {
				exec(t, db, `DELETE FROM lambda_alias WHERE name = 'a-2'`) // it would be a second fault: its function is gone
			}
			exec(t, db, `UPDATE `+table+` SET `+set+` WHERE name LIKE '%-2'`)
			s, err := Transform(t.Context(), db, Options{})
			if s != nil || transform.ExitCode(err) != transform.ExitInputError || strings.Contains(err.Error(), "a-1") || strings.Contains(err.Error(), "f-1") || !strings.Contains(err.Error(), "-2") || !strings.Contains(err.Error(), code) {
				t.Errorf("%s %s: want input error %s naming only the second, got %v", table, set, code, err)
			}
		}
	}

	if _, err := Transform(t.Context(), newDB(t, "f", "f"), Options{}); err == nil || !strings.Contains(err.Error(), "E_FUNCTION_TWICE") {
		t.Errorf("a function stored twice: %v", err)
	}
	db := newDB(t, "f")
	addAlias(t, db, "f", "prod", urlIAM, nil)
	addAlias(t, db, "f", "prod", urlNone, nil)
	if _, err := Transform(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "E_ALIAS_TWICE") {
		t.Errorf("an alias stored twice: %v", err)
	}
	db = newDB(t, "f")
	addAlias(t, db, "gone", "prod", urlNone, nil)
	if _, err := Transform(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "E_ALIAS_ID") || !strings.Contains(err.Error(), "gone:prod") {
		t.Errorf("an alias of a function that is not there: %v", err)
	}
	db = newDB(t, "f-1", "f-2")
	exec(t, db, `UPDATE lambda_function SET url_config = 'x' WHERE name = 'f-1'`)
	exec(t, db, `UPDATE lambda_function SET policy = 'x' WHERE name = 'f-2'`)
	if _, err := Transform(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "f-1") || !strings.Contains(err.Error(), "f-2") {
		t.Errorf("want every fault, not only the first: %v", err)
	}
}

func TestCheckOutputFindsFaults(t *testing.T) {
	db := newDB(t, "f-1", "f-2")
	err := CheckOutput(t.Context(), db, []byte(`{"assets":[{"id":"`+arn("f-1")+`"},{"id":"`+arn("f-1")+`"},{"id":"`+arn("f-3")+`"},{}]}`))
	if transform.ExitCode(err) != transform.ExitInternal {
		t.Fatalf("want an output ContractError, got %v", err)
	}
	for _, want := range []string{"f-1 appears 2 times", "f-2 appears 0 times", "f-3 is not", "(no id) is not"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
	if err := CheckOutput(t.Context(), db, []byte(`x`)); transform.ExitCode(err) != transform.ExitInternal {
		t.Errorf("not JSON: %v", err)
	}
}

// Captured copies every column in Tables, with JSON text as JSON values and
// text that is not JSON as a string.
func TestCaptured(t *testing.T) {
	db := newDB(t, "f-2", "f-1")
	exec(t, db, `UPDATE lambda_function SET policy = 'x' WHERE name = 'f-2'`)
	exec(t, db, `UPDATE lambda_function SET url_config = ? WHERE name = 'f-2'`, urlNone)
	addAlias(t, db, "f-1", "prod", urlIAM, nil)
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
	first, second := doc["lambda_function"][0], doc["lambda_function"][1]
	if first["name"] != "f-1" || first["policy"] != nil || first["url_config"] != nil {
		t.Errorf("first row %v", first)
	}
	if m, ok := second["url_config"].(map[string]any); !ok || m["AuthType"] != "NONE" {
		t.Errorf("url_config %v", second["url_config"])
	}
	if second["policy"] != "x" {
		t.Errorf("bad JSON text must stay a string: %v", second["policy"])
	}
}

func TestCheckSchema(t *testing.T) {
	for change, want := range map[string]string{
		`UPDATE _snapshot_meta SET schema_version = 99`:       "schema version 99",
		`UPDATE _snapshot_meta SET captured_at = 'yesterday'`: "captured_at",
		`DELETE FROM _snapshot_meta`:                          "metadata",
		`DROP TABLE lambda_function`:                          "lambda_function",
		`DROP TABLE lambda_alias`:                             "lambda_alias",
		`ALTER TABLE lambda_function DROP COLUMN url_config`:  "url_config",
	} {
		db := newDB(t)
		exec(t, db, change)
		if _, err := CheckSchema(t.Context(), db); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", change, want, err)
		}
	}
}

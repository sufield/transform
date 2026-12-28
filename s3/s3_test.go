package s3

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sufield/transform"
	_ "modernc.org/sqlite" // pure Go: transform's tests need no cgo
)

const (
	private    = `{"Grants":[{"Grantee":{"Type":"CanonicalUser","ID":"1f","URI":null},"Permission":"FULL_CONTROL"}]}`
	publicList = `{"Grants":[{"Grantee":{"Type":"CanonicalUser","ID":"1f","URI":null},"Permission":"FULL_CONTROL"},{"Grantee":{"Type":"Group","ID":null,"URI":"http://acs.amazonaws.com/groups/global/AllUsers"},"Permission":"READ"}]}`
	preferred  = `{"Rules":[{"ObjectOwnership":"BucketOwnerPreferred"}]}`
	enforced   = `{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}`
)

func arn(name string) string { return "arn:aws:s3:::" + name }

// anyone is a policy that lets everyone read and list the bucket.
func anyone(name string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:ListBucket"],"Resource":["` + arn(name) + `","` + arn(name) + `/*"]}]}`
}

// newDB holds one bucket for each name, all private and with no setting on.
func newDB(t *testing.T, names ...string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	exec(t, db, "CREATE TABLE s3_bucket ("+strings.Join(Tables["s3_bucket"], ", ")+")")
	exec(t, db, "CREATE TABLE s3_account_settings ("+strings.Join(Tables["s3_account_settings"], ", ")+")")
	exec(t, db, MetaDDL("main"))
	exec(t, db, `INSERT INTO _snapshot_meta VALUES ('2026-12-26T00:00:00Z', '111122223333', 'test', ?)`, SchemaVersion)
	for _, name := range names {
		exec(t, db, `INSERT INTO s3_bucket VALUES (?, ?, '111122223333', 'us-east-1', 0, 0, 0, 0, ?, ?, NULL)`, name, arn(name), preferred, private)
	}
	return db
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

const undecided = "undecided"

func yes(b bool) string { return strconv.FormatBool(b) }

// access returns the two fields of the only bucket in db: true, false or, if
// public_read is not there, undecided. public_list is always there.
func access(t *testing.T, db *sql.DB) (read, list string) {
	t.Helper()
	var doc struct {
		Assets []struct {
			Properties struct {
				Storage struct {
					Access struct {
						Read *bool `json:"public_read"`
						List *bool `json:"public_list"`
					}
				}
			}
		}
	}
	b := output(t, db)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Assets) != 1 {
		t.Fatalf("want one bucket: %s", b)
	}
	a := doc.Assets[0].Properties.Storage.Access
	if a.List == nil || strings.Contains(string(b), "null") {
		t.Fatalf("public_list is missing, or a field is null: %s", b)
	}
	if a.Read == nil {
		return undecided, yes(*a.List)
	}
	return yes(*a.Read), yes(*a.List)
}

// The same buckets give the same bytes, whatever order they were stored in.
func TestSameBytes(t *testing.T) {
	a, b := newDB(t, "b-1", "b-2", "b-3"), newDB(t, "b-3", "b-1", "b-2")
	want := output(t, a)
	if got := output(t, a); string(got) != string(want) {
		t.Errorf("second run differs:\n%s\n%s", got, want)
	}
	if got := output(t, b); string(got) != string(want) {
		t.Errorf("insertion order changes the output:\n%s\n%s", got, want)
	}
}

// No buckets is an empty list, not null, and a complete answer.
func TestNoBuckets(t *testing.T) {
	db := newDB(t)
	out := output(t, db)
	if !strings.Contains(string(out), `"assets":[]`) {
		t.Errorf("output %s", out)
	}
	if err := CheckOutput(t.Context(), db, out); err != nil {
		t.Error(err)
	}
}

// All 16 combinations of the four settings, on the bucket and on the account.
// Only two of them close what is already open: RestrictPublicBuckets the
// policy, IgnorePublicAcls the ACL. The two Block settings only refuse new
// public grants.
func TestFourSettings(t *testing.T) {
	for on := range 16 {
		blockACLs, blockPolicy, ignore, restrict := on&1, on>>1&1, on>>2&1, on>>3&1
		closed := yes(false) // public_read when the policy opens nothing
		if ignore == 0 {
			closed = undecided
		}
		read := closed
		if restrict == 0 {
			read = yes(true)
		}
		for _, where := range []string{"bucket", "account"} {
			for _, c := range []struct {
				name, acl          string
				policy             any
				wantRead, wantList string
			}{
				{"policy", private, anyone("b"), read, yes(restrict == 0)},
				{"ACL", publicList, nil, closed, yes(ignore == 0)},
				{"both", publicList, anyone("b"), read, yes(restrict == 0 || ignore == 0)},
			} {
				db := newDB(t, "b")
				exec(t, db, `UPDATE s3_bucket SET acl = ?, policy = ?`, c.acl, c.policy)
				if where == "bucket" {
					exec(t, db, `UPDATE s3_bucket SET block_public_acls = ?, block_public_policy = ?, ignore_public_acls = ?, restrict_public_buckets = ?`, blockACLs, blockPolicy, ignore, restrict)
				} else {
					exec(t, db, `INSERT INTO s3_account_settings VALUES ('111122223333', ?, ?, ?, ?)`, blockACLs, blockPolicy, ignore, restrict)
				}
				if read, list := access(t, db); read != c.wantRead || list != c.wantList {
					t.Errorf("%s, %s settings %04b: read %v list %v, want %v %v", c.name, where, on, read, list, c.wantRead, c.wantList)
				}
			}
		}
	}
}

// Without the account's settings the bucket is judged alone, and the caller
// can see that.
func TestAccountSettingsRead(t *testing.T) {
	db := newDB(t, "b")
	if run(t, db).AccountSettingsRead {
		t.Error("the snapshot has no account settings")
	}
	exec(t, db, `INSERT INTO s3_account_settings VALUES ('111122223333', 0, 0, 0, 0)`)
	if !run(t, db).AccountSettingsRead {
		t.Error("the snapshot has the account settings")
	}
}

// A public ACL on a bucket lists it. It doesn't open its objects: they have
// ACLs of their own, which the snapshot lacks, so ObjectACLs names the buckets
// where those count.
func TestACL(t *testing.T) {
	grant := func(who, permission string) string {
		return `{"Grants":[{"Grantee":{"Type":"Group","URI":"http://acs.amazonaws.com/groups/` + who + `"},"Permission":"` + permission + `"}]}`
	}
	for _, c := range []struct {
		name, acl string
		ownership any
		list      bool
		objects   bool
	}{
		{"private", private, preferred, false, true},
		{"everyone READ", grant("global/AllUsers", "READ"), preferred, true, true},
		{"everyone FULL_CONTROL", grant("global/AllUsers", "FULL_CONTROL"), "" /* not set */, true, true},
		{"everyone WRITE", grant("global/AllUsers", "WRITE"), preferred, false, true},
		{"everyone READ_ACP", grant("global/AllUsers", "READ_ACP"), preferred, false, true},
		{"everyone WRITE_ACP", grant("global/AllUsers", "WRITE_ACP"), preferred, false, true},
		{"AWS accounts only", grant("global/AuthenticatedUsers", "READ"), preferred, false, true},
		{"log delivery", grant("s3/LogDelivery", "WRITE"), preferred, false, true},
		{"no grants", `{"Grants":[]}`, preferred, false, true},
		{"ACLs turned off", publicList, enforced, false, false},
	} {
		db := newDB(t, "b")
		if c.ownership == "" {
			c.ownership = nil
		}
		exec(t, db, `UPDATE s3_bucket SET acl = ?, object_ownership_controls = ?`, c.acl, c.ownership)
		wantRead := yes(false)
		if c.objects {
			wantRead = undecided
		}
		if read, list := access(t, db); read != wantRead || list != yes(c.list) {
			t.Errorf("%s: read %v list %v, want %v %v", c.name, read, list, wantRead, c.list)
		}
		if got := slices.Equal(run(t, db).ObjectACLs, []string{arn("b")}); got != c.objects {
			t.Errorf("%s: ObjectACLs %v", c.name, run(t, db).ObjectACLs)
		}
		exec(t, db, `UPDATE s3_bucket SET ignore_public_acls = 1`)
		if got := run(t, db).ObjectACLs; len(got) != 0 {
			t.Errorf("%s: IgnorePublicAcls covers the objects too, got %v", c.name, got)
		}
	}
}

// An object's own ACL can make it public, and the snapshot has no object ACLs.
// So where they count, public_read is left out unless a policy makes it true:
// never false. ObjectACLs has the bucket's name whenever they count.
func TestObjectACLs(t *testing.T) {
	const writer = `{"Rules":[{"ObjectOwnership":"ObjectWriter"}]}`
	write := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:PutObject","Resource":"` + arn("b") + `/*"}]}`
	for ownership, aclsWork := range map[any]bool{nil: true, preferred: true, writer: true, enforced: false} {
		for _, ignore := range []struct {
			bucket  int
			account any // nil: the snapshot has no account settings
		}{{0, nil}, {1, nil}, {0, 0}, {0, 1}, {1, 0}, {1, 1}} {
			for _, p := range []struct {
				name     string
				policy   any
				restrict int
				opens    bool
			}{
				{"no policy", nil, 0, false},
				{"a policy that opens the objects", anyone("b"), 0, true},
				{"a policy that RestrictPublicBuckets closes", anyone("b"), 1, false},
				{"a policy that opens something else", write, 0, false},
			} {
				db := newDB(t, "b")
				exec(t, db, `UPDATE s3_bucket SET object_ownership_controls = ?, ignore_public_acls = ?, policy = ?, restrict_public_buckets = ?`, ownership, ignore.bucket, p.policy, p.restrict)
				if ignore.account != nil {
					exec(t, db, `INSERT INTO s3_account_settings VALUES ('111122223333', 0, 0, ?, 0)`, ignore.account)
				}
				count := aclsWork && ignore.bucket == 0 && ignore.account != 1
				want := yes(p.opens)
				if count && !p.opens {
					want = undecided
				}
				at := fmt.Sprintf("ownership %v, IgnorePublicAcls %d, account %v, %s", ownership, ignore.bucket, ignore.account, p.name)
				if read, list := access(t, db); read != want || list != yes(p.opens) {
					t.Errorf("%s: read %s list %s, want %s %v", at, read, list, want, p.opens)
				}
				if got := len(run(t, db).ObjectACLs) == 1; got != count {
					t.Errorf("%s: in ObjectACLs %v, want %v", at, got, count)
				}
			}
		}
	}
}

// Grants says through which door, for a library that fixes it.
func TestGrants(t *testing.T) {
	db := newDB(t, "b", "closed")
	exec(t, db, `UPDATE s3_bucket SET acl = ?, policy = ? WHERE name = 'b'`, publicList, anyone("b"))
	exec(t, db, `UPDATE s3_bucket SET acl = ?, policy = ?, ignore_public_acls = 1, restrict_public_buckets = 1 WHERE name = 'closed'`, publicList, anyone("closed"))
	want := []Grant{{"public_read", "policy", "#0"}, {"public_list", "policy", "#0"}, {"public_list", "acl", ""}}
	if got := run(t, db).Grants(arn("b")); !slices.Equal(got, want) {
		t.Errorf("grants %v, want %v", got, want)
	}
	if got := run(t, db).Grants(arn("closed")); len(got) != 0 {
		t.Errorf("a closed bucket has grants %v", got)
	}
}

// The other partitions have other ARNs, and the ACL groups have the same name.
func TestPartitions(t *testing.T) {
	for partition, region := range map[string]string{"aws": "eu-west-1", "aws-us-gov": "us-gov-west-1", "aws-cn": "cn-north-1"} {
		for _, c := range []struct {
			acl        string
			policy     any
			read, list string
		}{
			{private, strings.ReplaceAll(anyone("b"), "arn:aws:", "arn:"+partition+":"), "true", "true"},
			{publicList, nil, undecided, "true"},
			{private, nil, undecided, "false"},
		} {
			db := newDB(t, "b")
			exec(t, db, `UPDATE s3_bucket SET arn = ?, region = ?, acl = ?, policy = ?`, "arn:"+partition+":s3:::b", region, c.acl, c.policy)
			if read, list := access(t, db); read != c.read || list != c.list {
				t.Errorf("%s: read %v list %v, want %v %v", partition, read, list, c.read, c.list)
			}
			if err := CheckOutput(t.Context(), db, output(t, db)); err != nil {
				t.Error(err)
			}
		}
	}
}

// Nothing missing or unknown is guessed or read as safe.
func TestUnreadableRows(t *testing.T) {
	faults := map[string]string{
		`arn = NULL`:                                 "E_BUCKET_ID",
		`arn = 'arn:aws:s3:::other'`:                 "E_BUCKET_ID",
		`region = NULL`:                              "E_BUCKET_ID",
		`account_id = '1'`:                           "E_BUCKET_ID",
		`object_ownership_controls = 'x'`:            "E_OBJECT_OWNERSHIP_UNKNOWN",
		`object_ownership_controls = '{"Rules":[]}'`: "E_OBJECT_OWNERSHIP_UNKNOWN",
		`object_ownership_controls = '{"Rules":[{"ObjectOwnership":"Someone"}]}'`: "E_OBJECT_OWNERSHIP_UNKNOWN",
		`acl = NULL`:               "E_ACL_UNKNOWN",
		`acl = 'x'`:                "E_ACL_UNKNOWN",
		`acl = '{}'`:               "E_ACL_UNKNOWN",
		`acl = '{"Grants":null}'`:  "E_ACL_UNKNOWN",
		`acl = '{"grants":[]}'`:    "E_ACL_UNKNOWN",
		`acl = '{"Grants":["x"]}'`: "E_ACL_UNKNOWN",
		`acl = '{"Grants":[{"Permission":"READ"}]}'`:                                                                                             "E_ACL_UNKNOWN",
		`acl = '{"Grants":[{"Grantee":{"Type":"Robot"},"Permission":"READ"}]}'`:                                                                  "E_ACL_UNKNOWN",
		`acl = '{"Grants":[{"Grantee":{"Type":"Group"},"Permission":"READ"}]}'`:                                                                  "E_ACL_UNKNOWN",
		`acl = '{"Grants":[{"Grantee":{"Type":"Group","URI":"http://acs.amazonaws.com/groups/global/Everybody"},"Permission":"READ"}]}'`:         "E_ACL_UNKNOWN",
		`acl = '{"Grants":[{"Grantee":{"Type":"Group","URI":"http://acs.amazonaws.com/groups/global/AllUsers"},"Permission":"READ_AND_LIST"}]}'`: "E_ACL_UNKNOWN",
		`acl = '{"Grants":[{"Grantee":{"Type":"Group","URI":"http://acs.amazonaws.com/groups/global/AllUsers"}}]}'`:                              "E_ACL_UNKNOWN",
		`policy = ''`:                "E_POLICY_DOCUMENT_INVALID",
		`policy = 'x'`:               "E_POLICY_DOCUMENT_INVALID",
		`policy = '{"Statment":[]}'`: "E_POLICY_DOCUMENT_INVALID",
		`policy = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*"}]}'`: "E_STATEMENT_NO_RESOURCE",
		`policy = '{"Statement":[{"Effect":"Allow","Resource":"*","Action":"s3:*"}]}'`:  "E_STATEMENT_NO_PRINCIPAL",
	}
	for _, setting := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
		for _, v := range []string{"NULL", "2", "'yes'", "''"} {
			faults[setting+" = "+v] = "E_PUBLIC_ACCESS_BLOCK_UNKNOWN"
		}
	}
	for set, code := range faults {
		db := newDB(t, "b-1", "b-2")
		exec(t, db, `UPDATE s3_bucket SET `+set+` WHERE name = 'b-2'`)
		s, err := Transform(t.Context(), db, Options{})
		if s != nil || transform.ExitCode(err) != transform.ExitInputError || !strings.Contains(err.Error(), "b-2") || strings.Contains(err.Error(), "b-1") || !strings.Contains(err.Error(), code) {
			t.Errorf("%s: want input error %s naming only b-2, got %v", set, code, err)
		}
	}
	if _, err := Transform(t.Context(), newDB(t, "b-1", "b-1"), Options{}); err == nil || !strings.Contains(err.Error(), "E_BUCKET_TWICE") {
		t.Errorf("a bucket stored twice: %v", err)
	}
	db := newDB(t, "b-1", "b-2")
	exec(t, db, `UPDATE s3_bucket SET acl = NULL WHERE name = 'b-1'`)
	exec(t, db, `UPDATE s3_bucket SET policy = 'x' WHERE name = 'b-2'`)
	if _, err := Transform(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "b-1") || !strings.Contains(err.Error(), "b-2") {
		t.Errorf("want every fault, not only the first: %v", err)
	}
}

func TestUnreadableAccountSettings(t *testing.T) {
	for name, rows := range map[string]string{
		"a missing value":   `('111122223333', 1, 1, NULL, 1)`,
		"an unknown value":  `('111122223333', 1, 1, 'yes', 1)`,
		"another account":   `('999900001111', 1, 1, 1, 1)`,
		"no account":        `(NULL, 1, 1, 1, 1)`,
		"more than one row": `('111122223333', 1, 1, 1, 1), ('111122223333', 0, 0, 0, 0)`,
	} {
		db := newDB(t, "b")
		exec(t, db, `INSERT INTO s3_account_settings VALUES `+rows)
		if _, err := Transform(t.Context(), db, Options{}); transform.ExitCode(err) != transform.ExitInputError || !strings.Contains(err.Error(), "E_ACCOUNT_SETTINGS_UNKNOWN") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckOutputFindsFaults(t *testing.T) {
	db := newDB(t, "b-1", "b-2")
	err := CheckOutput(t.Context(), db, []byte(`{"assets":[{"id":"`+arn("b-1")+`"},{"id":"`+arn("b-1")+`"},{"id":"`+arn("b-3")+`"},{}]}`))
	if transform.ExitCode(err) != transform.ExitInternal {
		t.Fatalf("want an output ContractError, got %v", err)
	}
	for _, want := range []string{"b-1 appears 2 times", "b-2 appears 0 times", "b-3 is not", "(no id) is not"} {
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
	db := newDB(t, "b-2", "b-1")
	exec(t, db, `UPDATE s3_bucket SET policy = 'x' WHERE name = 'b-2'`)
	exec(t, db, `INSERT INTO s3_account_settings VALUES ('111122223333', 1, 0, 1, 0)`)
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
	first, second := doc["s3_bucket"][0], doc["s3_bucket"][1]
	if first["name"] != "b-1" || first["policy"] != nil || fmt.Sprint(first["block_public_acls"]) != "0" {
		t.Errorf("first row %v", first)
	}
	if m, ok := first["acl"].(map[string]any); !ok || m["Grants"] == nil {
		t.Errorf("acl %v", first["acl"])
	}
	if second["policy"] != "x" {
		t.Errorf("bad JSON text must stay a string: %v", second["policy"])
	}
}

func TestCheckSchema(t *testing.T) {
	for change, want := range map[string]string{
		`UPDATE _snapshot_meta SET schema_version = 99`:             "schema version 99",
		`UPDATE _snapshot_meta SET captured_at = 'yesterday'`:       "captured_at",
		`DELETE FROM _snapshot_meta`:                                "metadata",
		`DROP TABLE s3_bucket`:                                      "s3_bucket",
		`DROP TABLE s3_account_settings`:                            "s3_account_settings",
		`ALTER TABLE s3_bucket DROP COLUMN restrict_public_buckets`: "restrict_public_buckets",
	} {
		db := newDB(t)
		exec(t, db, change)
		if _, err := CheckSchema(t.Context(), db); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", change, want, err)
		}
	}
}

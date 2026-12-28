package rds

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/transform"
	_ "modernc.org/sqlite" // pure Go: transform's tests need no cgo
)

func arn(name string) string { return "arn:aws:rds:us-east-1:111122223333:db:" + name }

// properties of a database with these two values.
func want(public, encrypted bool) string {
	return fmt.Sprintf(`{"database":{"access":{"publicly_accessible":%t},"encryption":{"storage_encrypted":%t},"kind":"rds_instance"}}`, public, encrypted)
}

// newDB holds one MySQL database for each name: private, encrypted, on port
// 3306, in the group sg-1, which has no rules.
func newDB(t *testing.T, names ...string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	exec(t, db, "CREATE TABLE rds_db_instance ("+strings.Join(Tables["rds_db_instance"], ", ")+")")
	exec(t, db, "CREATE TABLE vpc_security_group ("+strings.Join(Tables["vpc_security_group"], ", ")+")")
	exec(t, db, MetaDDL("main"))
	exec(t, db, `INSERT INTO _snapshot_meta VALUES ('2026-12-28T00:00:00Z', '111122223333', 'test', ?)`, SchemaVersion)
	addGroup(t, db, "sg-1", `[]`)
	for _, name := range names {
		exec(t, db, `INSERT INTO rds_db_instance (db_instance_identifier, arn, account_id, region, engine, endpoint_address, endpoint_port, publicly_accessible, storage_encrypted, vpc_security_groups)
			VALUES (?, ?, '111122223333', 'us-east-1', 'mysql', ?, 3306, 0, 1, ?)`, name, arn(name), name+".abc.us-east-1.rds.amazonaws.com", groups("sg-1"))
	}
	return db
}

func addGroup(t *testing.T, db *sql.DB, id string, permissions any) {
	t.Helper()
	exec(t, db, `INSERT INTO vpc_security_group (group_id, ip_permissions) VALUES (?, ?)`, id, permissions)
}

// groups is a database's list of groups, as RDS returns it.
func groups(ids ...string) string {
	var list []string
	for _, id := range ids {
		list = append(list, `{"Status":"active","VpcSecurityGroupId":"`+id+`"}`)
	}
	return "[" + strings.Join(list, ",") + "]"
}

// permission is one entry of a group's rules, as EC2 returns it. ports is
// "3306", "3000..4000" or "" for none.
func permission(protocol, ports string, peers ...string) string {
	from, to, isRange := strings.Cut(ports, "..")
	if !isRange {
		to = from
	}
	if ports == "" {
		from, to = "null", "null"
	}
	list := map[string][]string{}
	for _, p := range peers {
		switch {
		case strings.HasPrefix(p, "sg-"):
			list["UserIdGroupPairs"] = append(list["UserIdGroupPairs"], `{"GroupId":"`+p+`","UserId":"111122223333"}`)
		case strings.HasPrefix(p, "pl-"):
			list["PrefixListIds"] = append(list["PrefixListIds"], `{"PrefixListId":"`+p+`"}`)
		case strings.Contains(p, ":"):
			list["Ipv6Ranges"] = append(list["Ipv6Ranges"], `{"CidrIpv6":"`+p+`"}`)
		default:
			list["IpRanges"] = append(list["IpRanges"], `{"CidrIp":"`+p+`"}`)
		}
	}
	out := fmt.Sprintf(`{"IpProtocol":%q,"FromPort":%s,"ToPort":%s`, protocol, from, to)
	for _, key := range []string{"IpRanges", "Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs"} {
		out += fmt.Sprintf(`,%q:[%s]`, key, strings.Join(list[key], ","))
	}
	return out + "}"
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

// properties returns the properties of the only database in db, keys sorted.
func properties(t *testing.T, db *sql.DB) string {
	t.Helper()
	var doc struct{ Assets []struct{ Properties any } }
	b := output(t, db)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Assets) != 1 {
		t.Fatalf("want one database: %s", b)
	}
	p, err := json.Marshal(doc.Assets[0].Properties)
	if err != nil {
		t.Fatal(err)
	}
	return string(p)
}

// The same databases give the same bytes, whatever order they were stored in.
func TestSameBytes(t *testing.T) {
	a, b := newDB(t, "d-1", "d-2", "d-3"), newDB(t, "d-3", "d-1", "d-2")
	want := output(t, a)
	if got := output(t, a); string(got) != string(want) {
		t.Errorf("second run differs:\n%s\n%s", got, want)
	}
	if got := output(t, b); string(got) != string(want) {
		t.Errorf("insertion order changes the output:\n%s\n%s", got, want)
	}
}

// No databases is an empty list, not null, and a complete answer.
func TestNoDatabases(t *testing.T) {
	db := newDB(t)
	out := output(t, db)
	if !strings.Contains(string(out), `"assets":[]`) {
		t.Errorf("output %s", out)
	}
	if err := CheckOutput(t.Context(), db, out); err != nil {
		t.Error(err)
	}
}

// The three fields, in each partition. What the rules say never changes them.
func TestFields(t *testing.T) {
	for partition, at := range map[string][2]string{
		"aws":        {"eu-west-1", "d.abc.eu-west-1.rds.amazonaws.com"},
		"aws-us-gov": {"us-gov-west-1", "d.abc.us-gov-west-1.rds.amazonaws.com"},
		"aws-cn":     {"cn-north-1", "d.abc.rds.cn-north-1.amazonaws.com.cn"},
	} {
		id := strings.NewReplacer("arn:aws:", "arn:"+partition+":", "us-east-1", at[0]).Replace(arn("d"))
		for _, public := range []bool{true, false} {
			for _, encrypted := range []bool{true, false} {
				for peer, inbound := range map[string]Inbound{"0.0.0.0/0": Anyone, "10.0.0.0/8": NoPublic} {
					db := newDB(t, "d")
					exec(t, db, `UPDATE vpc_security_group SET ip_permissions = ?`, "["+permission("tcp", "3306", peer)+"]")
					exec(t, db, `UPDATE rds_db_instance SET arn = ?, region = ?, endpoint_address = ?, publicly_accessible = ?, storage_encrypted = ?`, id, at[0], at[1], public, encrypted)
					if got := properties(t, db); got != want(public, encrypted) {
						t.Errorf("%s: %s, want %s", partition, got, want(public, encrypted))
					}
					if got := run(t, db).Database(id); got.Inbound != inbound || got.Port != 3306 {
						t.Errorf("%s: %+v, want %s on port 3306", partition, got, inbound)
					}
					if err := CheckOutput(t.Context(), db, output(t, db)); err != nil {
						t.Error(err)
					}
				}
			}
		}
	}
}

func TestEngineAndCluster(t *testing.T) {
	db := newDB(t, "d-1", "d-2")
	exec(t, db, `UPDATE rds_db_instance SET engine = 'aurora-mysql', db_cluster_identifier = 'c' WHERE db_instance_identifier = 'd-2'`)
	s := run(t, db)
	if a, b := s.Database(arn("d-1")), s.Database(arn("d-2")); a.Engine != "mysql" || a.Cluster != "" || b.Engine != "aurora-mysql" || b.Cluster != "c" {
		t.Errorf("d-1 %+v, d-2 %+v", a, b)
	}
	for _, engine := range []string{"aurora", "aurora-postgresql", "mariadb", "postgres", "oracle-se2-cdb", "sqlserver-ex", "db2-se", "custom-oracle-ee", "custom-sqlserver-web"} {
		db := newDB(t, "d")
		exec(t, db, `UPDATE rds_db_instance SET engine = ?`, engine)
		if got := run(t, db).Database(arn("d")).Engine; got != engine {
			t.Errorf("engine %q, want %q", got, engine)
		}
	}
}

// false on Aurora may be a cluster that is encrypted with a key that AWS owns:
// the field is left out, and the caller sees why. Nothing else changes.
func TestAuroraEncryption(t *testing.T) {
	for engine, isAurora := range map[string]bool{"aurora": true, "aurora-mysql": true, "aurora-postgresql": true, "mysql": false, "postgres": false} {
		for _, encrypted := range []bool{true, false} {
			for _, public := range []bool{true, false} {
				db := newDB(t, "d")
				// also a MySQL or PostgreSQL instance can be in a cluster
				exec(t, db, `UPDATE rds_db_instance SET engine = ?, db_cluster_identifier = 'c', publicly_accessible = ?, storage_encrypted = ?`, engine, public, encrypted)
				unknown := isAurora && !encrypted
				expected := want(public, encrypted)
				if unknown {
					expected = fmt.Sprintf(`{"database":{"access":{"publicly_accessible":%t},"encryption":{},"kind":"rds_instance"}}`, public)
				}
				if got := properties(t, db); got != expected {
					t.Errorf("%s: %s, want %s", engine, got, expected)
				}
				if got := run(t, db).Database(arn("d")).MaybeAWSOwnedKey; got != unknown {
					t.Errorf("%s, encrypted %t: MaybeAWSOwnedKey %t", engine, encrypted, got)
				}
			}
		}
	}
}

// Nothing missing or unknown is guessed or read as safe.
func TestUnreadableRows(t *testing.T) {
	bad := map[string]map[string]string{"rds_db_instance": {}, "vpc_security_group": {}}
	for set, code := range map[string]string{
		`db_instance_identifier = NULL`:                 "E_DATABASE_ID",
		`db_instance_identifier = ''`:                   "E_DATABASE_ID",
		`arn = NULL`:                                    "E_DATABASE_ID",
		`arn = 'arn:aws:rds:x'`:                         "E_DATABASE_ID",
		`region = NULL`:                                 "E_DATABASE_ID",
		`region = 'eu-west-1'`:                          "E_DATABASE_ID",
		`account_id = NULL`:                             "E_DATABASE_ID",
		`account_id = '1'`:                              "E_DATABASE_ID",
		`engine = NULL`:                                 "E_ENGINE_UNKNOWN",
		`engine = ''`:                                   "E_ENGINE_UNKNOWN",
		`engine = 'neptune'`:                            "E_ENGINE_UNKNOWN",
		`engine = 'docdb'`:                              "E_ENGINE_UNKNOWN",
		`endpoint_port = 'x'`:                           "E_PORT_UNKNOWN",
		`endpoint_port = 65536`:                         "E_PORT_UNKNOWN",
		`endpoint_port = -1`:                            "E_PORT_UNKNOWN",
		`vpc_security_groups = NULL`:                    "E_SECURITY_GROUPS_UNKNOWN",
		`vpc_security_groups = 'x'`:                     "E_SECURITY_GROUPS_UNKNOWN",
		`vpc_security_groups = 'null'`:                  "E_SECURITY_GROUPS_UNKNOWN",
		`vpc_security_groups = '{}'`:                    "E_SECURITY_GROUPS_UNKNOWN",
		`vpc_security_groups = '[]'`:                    "E_SECURITY_GROUPS_UNKNOWN",
		`vpc_security_groups = '["x"]'`:                 "E_SECURITY_GROUPS_UNKNOWN",
		`vpc_security_groups = '[{"Status":"active"}]'`: "E_SECURITY_GROUPS_UNKNOWN",
	} {
		bad["rds_db_instance"][set] = code
	}
	for column, code := range map[string]string{"publicly_accessible": "E_PUBLICLY_ACCESSIBLE_UNKNOWN", "storage_encrypted": "E_STORAGE_ENCRYPTED_UNKNOWN"} {
		for _, value := range []string{"NULL", "''", "'x'", "'false'", "2", "-1"} {
			bad["rds_db_instance"][column+" = "+value] = code
		}
	}
	for permissions, code := range map[string]string{
		`NULL`:                                  "E_RULES_UNKNOWN", // never "no rules"
		`''`:                                    "E_RULES_UNKNOWN",
		`'x'`:                                   "E_RULES_UNKNOWN",
		`'null'`:                                "E_RULES_UNKNOWN",
		`'{}'`:                                  "E_RULES_UNKNOWN",
		`'["x"]'`:                               "E_RULE_UNREADABLE",
		`'[null]'`:                              "E_RULE_UNREADABLE",
		`'[{}]'`:                                "E_RULE_UNREADABLE",
		`'[` + permission("tcp", "3306") + `]'`: "E_RULE_UNREADABLE", // from nowhere
		`'[` + permission("tcp", "", "10.0.0.0/8") + `]'`:                                           "E_RULE_UNREADABLE",
		`'[` + permission("tcp", "4000..3000", "10.0.0.0/8") + `]'`:                                 "E_RULE_UNREADABLE",
		`'[` + permission("tcp", "3306..70000", "10.0.0.0/8") + `]'`:                                "E_RULE_UNREADABLE",
		`'[` + permission("", "3306", "10.0.0.0/8") + `]'`:                                          "E_RULE_UNREADABLE",
		`'[` + permission("TCP", "3306", "10.0.0.0/8") + `]'`:                                       "E_RULE_UNREADABLE",
		`'[` + permission("tcp", "3306", "x") + `]'`:                                                "E_RULE_UNREADABLE",
		`'[` + permission("tcp", "3306", "10.0.0.0") + `]'`:                                         "E_RULE_UNREADABLE",
		`'[{"IpProtocol":"tcp","FromPort":"x","ToPort":"x","IpRanges":[{"CidrIp":"10.0.0.0/8"}]}]'`: "E_RULE_UNREADABLE",
		`'[{"IpProtocol":"-1","IpRanges":"x"}]'`:                                                    "E_RULE_UNREADABLE",
		`'[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"10.0.0.0/8"},{"CidrIP":"0.0.0.0/0"}]}]'`:       "E_RULE_UNREADABLE",
	} {
		bad["vpc_security_group"]["ip_permissions = "+permissions] = code
	}
	for table, sets := range bad {
		for set, code := range sets {
			db := newDB(t, "d-1", "d-2")
			addGroup(t, db, "sg-2", `[]`)
			exec(t, db, `UPDATE rds_db_instance SET vpc_security_groups = ? WHERE db_instance_identifier = 'd-2'`, groups("sg-2"))
			key := map[string]string{"rds_db_instance": "db_instance_identifier", "vpc_security_group": "group_id"}[table]
			exec(t, db, `UPDATE `+table+` SET `+set+` WHERE `+key+` LIKE '%-2'`)
			s, err := Transform(t.Context(), db, Options{})
			if s != nil || transform.ExitCode(err) != transform.ExitInputError || strings.Contains(err.Error(), "d-1") || strings.Contains(err.Error(), "sg-1") || !strings.Contains(err.Error(), "-2") || !strings.Contains(err.Error(), code) {
				t.Errorf("%s %s: want input error %s naming only the second, got %v", table, set, code, err)
			}
		}
	}

	if _, err := Transform(t.Context(), newDB(t, "d", "d"), Options{}); err == nil || !strings.Contains(err.Error(), "E_DATABASE_TWICE") {
		t.Errorf("a database stored twice: %v", err)
	}
	db := newDB(t, "d")
	addGroup(t, db, "sg-1", `[]`)
	if _, err := Transform(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "E_GROUP_TWICE") {
		t.Errorf("a group stored twice: %v", err)
	}
	db = newDB(t, "d-1", "d-2")
	exec(t, db, `UPDATE rds_db_instance SET publicly_accessible = NULL WHERE db_instance_identifier = 'd-1'`)
	exec(t, db, `UPDATE rds_db_instance SET storage_encrypted = NULL WHERE db_instance_identifier = 'd-2'`)
	if _, err := Transform(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "d-1") || !strings.Contains(err.Error(), "d-2") {
		t.Errorf("want every fault, not only the first: %v", err)
	}
}

func TestCheckOutputFindsFaults(t *testing.T) {
	db := newDB(t, "d-1", "d-2")
	err := CheckOutput(t.Context(), db, []byte(`{"assets":[{"id":"`+arn("d-1")+`"},{"id":"`+arn("d-1")+`"},{"id":"`+arn("d-3")+`"},{}]}`))
	if transform.ExitCode(err) != transform.ExitInternal {
		t.Fatalf("want an output ContractError, got %v", err)
	}
	for _, want := range []string{"d-1 appears 2 times", "d-2 appears 0 times", "d-3 is not", "(no id) is not"} {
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
	db := newDB(t, "d-2", "d-1")
	addGroup(t, db, "sg-0", "x")
	exec(t, db, `UPDATE rds_db_instance SET vpc_security_groups = 'x' WHERE db_instance_identifier = 'd-2'`)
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
	first, second := doc["rds_db_instance"][0], doc["rds_db_instance"][1]
	if _, ok := first["vpc_security_groups"].([]any); !ok || first["db_instance_identifier"] != "d-1" || first["db_cluster_identifier"] != nil {
		t.Errorf("first row %v", first)
	}
	if second["vpc_security_groups"] != "x" || doc["vpc_security_group"][0]["ip_permissions"] != "x" {
		t.Errorf("bad JSON text must stay a string: %s", b)
	}
}

func TestCheckSchema(t *testing.T) {
	for change, want := range map[string]string{
		`UPDATE _snapshot_meta SET schema_version = 99`:               "schema version 99",
		`UPDATE _snapshot_meta SET captured_at = 'yesterday'`:         "captured_at",
		`DELETE FROM _snapshot_meta`:                                  "metadata",
		`DROP TABLE rds_db_instance`:                                  "rds_db_instance",
		`DROP TABLE vpc_security_group`:                               "vpc_security_group",
		`ALTER TABLE rds_db_instance DROP COLUMN publicly_accessible`: "publicly_accessible",
		`ALTER TABLE vpc_security_group DROP COLUMN ip_permissions`:   "ip_permissions",
	} {
		db := newDB(t)
		exec(t, db, change)
		if _, err := CheckSchema(t.Context(), db); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", change, want, err)
		}
	}
}

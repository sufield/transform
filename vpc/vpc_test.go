package vpc

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/transform"
	_ "modernc.org/sqlite" // pure Go: transform's tests need no cgo
)

func arn(id string) string { return "arn:aws:ec2:us-east-1:111122223333:security-group/" + id }

const (
	open      = `{"network":{"kind":"security_group","security_group":{"ssh_from_internal_cidr":true}}}`
	closed    = `{"network":{"kind":"security_group","security_group":{"ssh_from_internal_cidr":false}}}`
	undecided = `{"network":{"kind":"security_group","security_group":{}}}`
)

// newDB holds one group for each ID, without rules, in vpc-prod: 10.20.0.0/16,
// with one route table for its subnets and no peering.
func newDB(t *testing.T, ids ...string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for table, cols := range Tables {
		if table != "_snapshot_meta" {
			exec(t, db, "CREATE TABLE "+table+" ("+strings.Join(cols, ", ")+")")
		}
	}
	exec(t, db, MetaDDL("main"))
	exec(t, db, `INSERT INTO _snapshot_meta VALUES ('2026-12-28T00:00:00Z', '111122223333', 'test', ?)`, SchemaVersion)
	addVPC(t, db, "vpc-prod", "prod", "10.20.0.0/16")
	addRoutes(t, db, "rtb-prod", "vpc-prod", subnet)
	for _, id := range ids {
		exec(t, db, `INSERT INTO vpc_security_group (group_id, arn, account_id, region, vpc_id, ip_permissions) VALUES (?, ?, '111122223333', 'us-east-1', 'vpc-prod', '[]')`, id, arn(id))
	}
	return db
}

func addVPC(t *testing.T, db *sql.DB, id, title string, ranges ...string) {
	t.Helper()
	var list []string
	for _, r := range ranges {
		list = append(list, `{"AssociationId":"a","CidrBlock":"`+r+`","CidrBlockState":{"State":"associated","StatusMessage":null}}`)
	}
	exec(t, db, `INSERT INTO vpc (vpc_id, title, cidr_block_association_set) VALUES (?, ?, ?)`, id, title, "["+strings.Join(list, ",")+"]")
}

// What a route table can be associated with.
const (
	subnet  = `{"Main":false,"SubnetId":"subnet-1","GatewayId":null}`
	mainTab = `{"Main":true,"SubnetId":null,"GatewayId":null}`
	gateway = `{"Main":false,"SubnetId":null,"GatewayId":"igw-1"}`
)

func addRoutes(t *testing.T, db *sql.DB, id, vpc, association string, routes ...string) {
	t.Helper()
	exec(t, db, `INSERT INTO vpc_route_table (route_table_id, vpc_id, associations, routes) VALUES (?, ?, ?, ?)`, id, vpc, "["+association+"]", "["+strings.Join(routes, ",")+"]")
}

// route to destination, a range or a prefix list, through a peering.
func route(destination, peering string) string {
	key := "DestinationCidrBlock"
	if strings.HasPrefix(destination, "pl-") {
		key = "DestinationPrefixListId"
	}
	return fmt.Sprintf(`{%q:%q,"State":"active","VpcPeeringConnectionId":%q}`, key, destination, peering)
}

// addPeering is one that the VPC from asked for, in the account 111122223333.
func addPeering(t *testing.T, db *sql.DB, id, status, from, fromRange, to, toRange string) {
	t.Helper()
	list := func(r string) string { return `[{"CidrBlock":"` + r + `"}]` }
	exec(t, db, `INSERT INTO vpc_peering_connection (id, status_code, requester_vpc_id, requester_owner_id, requester_region, requester_cidr_block_set, accepter_vpc_id, accepter_owner_id, accepter_region, accepter_cidr_block_set)
		VALUES (?, ?, ?, '111122223333', 'us-east-1', ?, ?, '111122223333', 'us-east-1', ?)`, id, status, from, list(fromRange), to, list(toRange))
}

// permission is one entry of a group's rules, as EC2 returns it. ports is
// "22", "20..30" or "" for none.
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
			list["IpRanges"] = append(list["IpRanges"], `{"CidrIp":"`+p+`","Description":"from `+p+`"}`)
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

// properties returns the properties of the only group in db, keys sorted.
func properties(t *testing.T, db *sql.DB) string {
	t.Helper()
	var doc struct{ Assets []struct{ Properties any } }
	b := output(t, db)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Assets) != 1 {
		t.Fatalf("want one group: %s", b)
	}
	p, err := json.Marshal(doc.Assets[0].Properties)
	if err != nil {
		t.Fatal(err)
	}
	return string(p)
}

// The same groups give the same bytes, whatever order they were stored in.
func TestSameBytes(t *testing.T) {
	a, b := newDB(t, "sg-1", "sg-2", "sg-3"), newDB(t, "sg-3", "sg-1", "sg-2")
	want := output(t, a)
	if got := output(t, a); string(got) != string(want) {
		t.Errorf("second run differs:\n%s\n%s", got, want)
	}
	if got := output(t, b); string(got) != string(want) {
		t.Errorf("insertion order changes the output:\n%s\n%s", got, want)
	}
}

// No groups is an empty list, not null, and a complete answer.
func TestNoGroups(t *testing.T) {
	db := newDB(t)
	out := output(t, db)
	if !strings.Contains(string(out), `"assets":[]`) {
		t.Errorf("output %s", out)
	}
	if err := CheckOutput(t.Context(), db, out); err != nil {
		t.Error(err)
	}
}

// The fields, in each partition.
func TestFields(t *testing.T) {
	for partition, region := range map[string]string{"aws": "eu-west-1", "aws-us-gov": "us-gov-west-1", "aws-cn": "cn-north-1"} {
		id := strings.NewReplacer("arn:aws:", "arn:"+partition+":", "us-east-1", region).Replace(arn("sg-1"))
		for peer, want := range map[string]string{"10.0.0.0/8": open, "sg-9": closed, "pl-1": undecided} {
			db := newDB(t, "sg-1")
			exec(t, db, `UPDATE vpc_security_group SET arn = ?, region = ?, ip_permissions = ?`, id, region, "["+permission("tcp", "22", peer)+"]")
			if got := properties(t, db); got != want {
				t.Errorf("%s, from %s: %s, want %s", partition, peer, got, want)
			}
			if got := run(t, db).Group(id); (len(got.SSH) == 1) != (want == open) || (len(got.PrefixLists) == 1) != (want == undecided) {
				t.Errorf("%s, from %s: %+v", partition, peer, got)
			}
			if err := CheckOutput(t.Context(), db, output(t, db)); err != nil {
				t.Error(err)
			}
		}
	}
}

// Nothing missing or unknown is guessed or read as safe.
func TestUnreadableRows(t *testing.T) {
	type bad struct{ table, set, code string }
	var all []bad
	for set, code := range map[string]string{
		`group_id = NULL`:           "E_GROUP_ID",
		`group_id = ''`:             "E_GROUP_ID",
		`arn = NULL`:                "E_GROUP_ID",
		`arn = 'arn:aws:ec2:x'`:     "E_GROUP_ID",
		`region = NULL`:             "E_GROUP_ID",
		`region = 'eu-west-1'`:      "E_GROUP_ID",
		`account_id = NULL`:         "E_GROUP_ID",
		`account_id = '1'`:          "E_GROUP_ID",
		`vpc_id = NULL`:             "E_GROUP_VPC_UNKNOWN",
		`vpc_id = ''`:               "E_GROUP_VPC_UNKNOWN",
		`ip_permissions = NULL`:     "E_RULES_UNKNOWN", // never "no rules"
		`ip_permissions = 'x'`:      "E_RULES_UNKNOWN",
		`ip_permissions = 'null'`:   "E_RULES_UNKNOWN",
		`ip_permissions = '{}'`:     "E_RULES_UNKNOWN",
		`ip_permissions = '[null]'`: "E_RULE_UNREADABLE",
		`ip_permissions = '[{}]'`:   "E_RULE_UNREADABLE",
		`ip_permissions = '["x"]'`:  "E_RULE_UNREADABLE",
		`ip_permissions = '[` + permission("tcp", "22") + `]'`:                   "E_RULE_UNREADABLE", // from nowhere
		`ip_permissions = '[` + permission("tcp", "", "10.0.0.0/8") + `]'`:       "E_RULE_UNREADABLE",
		`ip_permissions = '[` + permission("tcp", "30..20", "10.0.0.0/8") + `]'`: "E_RULE_UNREADABLE",
		`ip_permissions = '[` + permission("TCP", "22", "10.0.0.0/8") + `]'`:     "E_RULE_UNREADABLE",
		`ip_permissions = '[` + permission("tcp", "22", "x") + `]'`:              "E_RULE_UNREADABLE",
		`ip_permissions = '[` + permission("tcp", "443", "x") + `]'`:             "E_RULE_UNREADABLE",
		`ip_permissions = '[` + permission("tcp", "22", "10.0.0.0") + `]'`:       "E_RULE_UNREADABLE",
	} {
		all = append(all, bad{"vpc_security_group", set, code})
	}
	for set, code := range map[string]string{
		`vpc_id = NULL`: "E_VPC_ID",
		`vpc_id = ''`:   "E_VPC_ID",
	} {
		all = append(all, bad{"vpc", set, code})
	}
	for _, value := range []string{`NULL`, `'x'`, `'null'`, `'{}'`, `'[]'`, `'["x"]'`, `'[{"CidrBlock":"10.1.0.0/16"}]'`, `'[{"CidrBlockState":{"State":"associated"}}]'`,
		`'[{"CidrBlock":"x","CidrBlockState":{"State":"associated"}}]'`} {
		all = append(all, bad{"vpc", "cidr_block_association_set = " + value, "E_VPC_RANGES_UNKNOWN"})
	}
	for _, set := range []string{`status_code = NULL`, `status_code = ''`, `status_code = 'Active'`, `id = NULL`,
		`requester_vpc_id = NULL`, `accepter_vpc_id = ''`, `requester_owner_id = NULL`, `accepter_region = NULL`,
		`accepter_cidr_block_set = NULL`, `accepter_cidr_block_set = 'null'`, `requester_cidr_block_set = '[]'`, `accepter_cidr_block_set = '[{}]'`, `accepter_cidr_block_set = '[{"CidrBlock":"x"}]'`} {
		all = append(all, bad{"vpc_peering_connection", set, "E_PEERING_UNKNOWN"})
	}
	for _, set := range []string{`vpc_id = NULL`, `associations = NULL`, `associations = 'x'`, `associations = 'null'`, `routes = NULL`, `routes = 'null'`, `routes = '{}'`,
		`routes = '["x"]'`, `routes = '[{"VpcPeeringConnectionId":"pcx-2","DestinationCidrBlock":"10.20.0.0/16"}]'`,
		`routes = '[{"VpcPeeringConnectionId":"pcx-2","State":"active"}]'`, `routes = '[` + route("x", "pcx-2") + `]'`} {
		all = append(all, bad{"vpc_route_table", set, "E_ROUTES_UNKNOWN"})
	}
	key := map[string]string{"vpc_security_group": "group_id", "vpc": "vpc_id", "vpc_peering_connection": "id", "vpc_route_table": "route_table_id"}
	for _, c := range all {
		db := newDB(t, "sg-1", "sg-2")
		addVPC(t, db, "vpc-2", "two-2", "10.30.0.0/16")
		addPeering(t, db, "pcx-1", "deleted", "vpc-prod", "10.20.0.0/16", "vpc-gone", "10.90.0.0/16")
		addPeering(t, db, "pcx-2", "active", "vpc-prod", "10.20.0.0/16", "vpc-2", "10.30.0.0/16")
		addRoutes(t, db, "rtb-2", "vpc-2", subnet, route("10.20.0.0/16", "pcx-2"))
		addRoutes(t, db, "rtb-3", "vpc-prod", subnet, route("10.30.0.0/16", "pcx-2"))
		run(t, db) // fine before the change
		exec(t, db, `UPDATE `+c.table+` SET `+c.set+` WHERE `+key[c.table]+` LIKE '%-2'`)
		s, err := Transform(t.Context(), db, Options{})
		if s != nil || transform.ExitCode(err) != transform.ExitInputError || !strings.Contains(err.Error(), "-2") || !strings.Contains(err.Error(), c.code) {
			t.Errorf("%s %s: want input error %s naming the second, got %v", c.table, c.set, c.code, err)
		} else if strings.Contains(err.Error(), "sg-1") || strings.Contains(err.Error(), "pcx-1") {
			t.Errorf("%s %s: names one that is fine: %v", c.table, c.set, err)
		}
	}

	if _, err := Transform(t.Context(), newDB(t, "sg-1", "sg-1"), Options{}); err == nil || !strings.Contains(err.Error(), "E_GROUP_TWICE") {
		t.Errorf("a group stored twice: %v", err)
	}
	db := newDB(t, "sg-1")
	addVPC(t, db, "vpc-prod", "", "10.20.0.0/16")
	if _, err := Transform(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "E_VPC_TWICE") {
		t.Errorf("a VPC stored twice: %v", err)
	}
	db = newDB(t, "sg-1", "sg-2")
	exec(t, db, `UPDATE vpc_security_group SET vpc_id = NULL WHERE group_id = 'sg-1'`)
	exec(t, db, `UPDATE vpc_security_group SET ip_permissions = NULL WHERE group_id = 'sg-2'`)
	if _, err := Transform(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "sg-1") || !strings.Contains(err.Error(), "sg-2") {
		t.Errorf("want every fault, not only the first: %v", err)
	}
}

func TestCheckOutputFindsFaults(t *testing.T) {
	db := newDB(t, "sg-1", "sg-2")
	err := CheckOutput(t.Context(), db, []byte(`{"assets":[{"id":"`+arn("sg-1")+`"},{"id":"`+arn("sg-1")+`"},{"id":"`+arn("sg-3")+`"},{}]}`))
	if transform.ExitCode(err) != transform.ExitInternal {
		t.Fatalf("want an output ContractError, got %v", err)
	}
	for _, want := range []string{"sg-1 appears 2 times", "sg-2 appears 0 times", "sg-3 is not", "(no id) is not"} {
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
	db := newDB(t, "sg-2", "sg-1")
	addPeering(t, db, "pcx-1", "deleted", "vpc-prod", "10.20.0.0/16", "vpc-gone", "10.90.0.0/16")
	exec(t, db, `UPDATE vpc_security_group SET ip_permissions = 'x' WHERE group_id = 'sg-2'`)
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
		for column, value := range doc[table][0] {
			text, isText := value.(string)
			if isText && strings.HasPrefix(text, "[") {
				t.Errorf("%s.%s is text, not JSON: %s", table, column, text)
			}
		}
	}
	first, second := doc["vpc_security_group"][0], doc["vpc_security_group"][1]
	if _, ok := first["ip_permissions"].([]any); !ok || first["group_id"] != "sg-1" || second["ip_permissions"] != "x" {
		t.Errorf("first %v, second %v", first, second)
	}
}

func TestCheckSchema(t *testing.T) {
	changes := map[string]string{
		`UPDATE _snapshot_meta SET schema_version = 99`:             "schema version 99",
		`UPDATE _snapshot_meta SET captured_at = 'yesterday'`:       "captured_at",
		`DELETE FROM _snapshot_meta`:                                "metadata",
		`ALTER TABLE vpc_security_group DROP COLUMN ip_permissions`: "ip_permissions",
	}
	for table := range Tables {
		changes["DROP TABLE "+table] = table
	}
	for change, want := range changes {
		db := newDB(t)
		exec(t, db, change)
		if _, err := CheckSchema(t.Context(), db); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", change, want, err)
		}
	}
}

func same(a, b any) bool { return reflect.DeepEqual(a, b) }

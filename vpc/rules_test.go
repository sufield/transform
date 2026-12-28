package vpc

import (
	"database/sql"
	"strings"
	"testing"
)

// Which single rule opens SSH to a private range, and which leaves it undecided.
func TestOpensSSH(t *testing.T) {
	for _, c := range []struct{ name, permission, want string }{
		{"port 22", permission("tcp", "22", "10.0.0.0/8"), open},
		{"protocol number", permission("6", "22", "10.0.0.0/8"), open},
		{"all protocols", permission("-1", "", "10.0.0.0/8"), open},
		{"all ports", permission("tcp", "0..65535", "10.0.0.0/8"), open},
		{"a range with 22", permission("tcp", "20..30", "10.0.0.0/8"), open},
		{"first of a range", permission("tcp", "22..30", "10.0.0.0/8"), open},
		{"last of a range", permission("tcp", "20..22", "10.0.0.0/8"), open},
		{"below", permission("tcp", "0..21", "10.0.0.0/8"), closed},
		{"above", permission("tcp", "23..65535", "10.0.0.0/8"), closed},
		{"HTTPS, as in the lab", permission("tcp", "443", "10.10.0.0/16"), closed},
		{"UDP", permission("udp", "22", "10.0.0.0/8"), closed},
		{"ping", permission("icmp", "-1..-1", "10.0.0.0/8"), closed},

		{"172.16.0.0/12", permission("tcp", "22", "172.16.0.0/12"), open},
		{"192.168.0.0/16", permission("tcp", "22", "192.168.0.0/16"), open},
		{"one address", permission("tcp", "22", "192.168.1.1/32"), open},
		{"next to private", permission("tcp", "22", "172.32.0.0/16"), closed},
		{"everyone", permission("tcp", "22", "0.0.0.0/0"), open}, // private addresses too
		{"everyone, all protocols", permission("-1", "", "0.0.0.0/0"), open},
		{"everyone, other port", permission("tcp", "443", "0.0.0.0/0"), closed},
		{"half of all", permission("tcp", "22", "0.0.0.0/1"), open},
		{"172.0.0.0/8", permission("tcp", "22", "172.0.0.0/8"), open},
		{"10.0.0.0/7", permission("tcp", "22", "10.0.0.0/7"), open},
		{"192.0.0.0/8", permission("tcp", "22", "192.0.0.0/8"), open},
		{"100.64.0.0/10", permission("tcp", "22", "100.64.0.0/10"), closed},
		{"11.0.0.0/8", permission("tcp", "22", "11.0.0.0/8"), closed},
		{"203.0.113.0/24", permission("tcp", "22", "203.0.113.0/24"), closed},
		{"everyone, IPv6", permission("tcp", "22", "::/0"), closed}, // but in Group.IPv6
		{"everyone, IPv6, and a prefix list", permission("tcp", "22", "::/0", "pl-1"), undecided},
		{"public", permission("tcp", "22", "203.0.113.10/32"), closed},

		{"a security group", permission("tcp", "22", "sg-9"), closed},
		{"a security group, all protocols", permission("-1", "", "sg-1"), closed},
		{"a security group and a range", permission("tcp", "22", "sg-9", "10.0.0.0/8"), open},
		{"a prefix list", permission("tcp", "22", "pl-1"), undecided},
		{"a prefix list, other port", permission("tcp", "443", "pl-1"), closed},
		{"a prefix list and a range", permission("tcp", "22", "pl-1", "10.0.0.0/8"), open},
	} {
		db := newDB(t, "sg-1")
		exec(t, db, `UPDATE vpc_security_group SET ip_permissions = ?`, "["+c.permission+"]")
		if got := properties(t, db); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// Every rule that counts is listed, exactly as it has to be revoked and added again.
func TestEveryRule(t *testing.T) {
	db := newDB(t, "sg-1")
	exec(t, db, `UPDATE vpc_security_group SET ip_permissions = ?`, "["+permission("tcp", "443", "10.20.0.0/16")+","+
		permission("6", "20..30", "10.20.0.0/16", "192.168.1.0/24", "sg-9", "pl-1")+","+permission("-1", "", "10.20.1.0/24")+"]")
	prod := []VPC{{ID: "vpc-prod", Name: "prod"}}
	want := Group{PrefixLists: []string{"pl-1"}, SSH: []Rule{
		{Group: "sg-1", Protocol: "-1", Range: "10.20.1.0/24", Description: "from 10.20.1.0/24", Owners: prod},
		{Group: "sg-1", Protocol: "tcp", FromPort: 20, ToPort: 30, Range: "10.20.0.0/16", Description: "from 10.20.0.0/16", Owners: prod},
		{Group: "sg-1", Protocol: "tcp", FromPort: 20, ToPort: 30, Range: "192.168.1.0/24", Description: "from 192.168.1.0/24", Unknown: true},
	}}
	if got := run(t, db).Group(arn("sg-1")); !same(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// How far each rule reaches: only private addresses, also public ones, or
// everyone. The rules for IPv6 are listed apart.
func TestReach(t *testing.T) {
	prod := []VPC{{ID: "vpc-prod", Name: "prod"}}
	for _, c := range []struct {
		cidr             string
		public, everyone bool
		owners           []VPC
	}{
		{"10.0.0.0/8", false, false, prod},
		{"172.16.0.0/12", false, false, nil},
		{"192.168.1.0/24", false, false, nil},
		{"10.0.0.0/7", true, false, prod},
		{"172.0.0.0/8", true, false, nil},
		{"192.0.0.0/8", true, false, nil},
		{"0.0.0.0/1", true, false, prod},
		{"0.0.0.0/0", true, true, prod},
		{"::/0", true, true, nil},
		{"2600::/16", true, false, nil},
		{"fc00::/6", true, false, nil},
		{"fd00::/8", false, false, nil},
	} {
		db := newDB(t, "sg-1")
		exec(t, db, `UPDATE vpc_security_group SET ip_permissions = ?`, "["+permission("tcp", "22", c.cidr)+","+permission("tcp", "443", "::/0")+"]")
		r := Rule{Group: "sg-1", Protocol: "tcp", FromPort: 22, ToPort: 22, Range: c.cidr, Public: c.public, Everyone: c.everyone, Owners: c.owners, Unknown: true}
		want := Group{IPv6: []Rule{r}}
		if !strings.Contains(c.cidr, ":") {
			r.Description = "from " + c.cidr
			want = Group{SSH: []Rule{r}}
		}
		if got := run(t, db).Group(arn("sg-1")); !same(got, want) {
			t.Errorf("%s:\ngot  %+v\nwant %+v", c.cidr, got, want)
		}
	}
}

// Whose range it is. The group is in vpc-prod, 10.20.0.0/16; vpc-dev is
// 10.10.0.0/16.
func TestOwners(t *testing.T) {
	prod := VPC{ID: "vpc-prod", Name: "prod"}
	dev := VPC{ID: "vpc-dev", Name: "dev", Peering: "pcx-1", Account: "111122223333", Region: "us-east-1"}
	peer := func(status string) func(*testing.T, *sql.DB) {
		return func(t *testing.T, db *sql.DB) {
			addPeering(t, db, "pcx-1", status, "vpc-dev", "10.10.0.0/16", "vpc-prod", "10.20.0.0/16")
		}
	}
	// routes replaces the route tables of a VPC.
	routes := func(vpc, association string, list ...string) func(*testing.T, *sql.DB) {
		return func(t *testing.T, db *sql.DB) {
			exec(t, db, `DELETE FROM vpc_route_table WHERE vpc_id = ?`, vpc)
			addRoutes(t, db, "rtb-new", vpc, association, list...)
		}
	}
	there, back := route("10.10.0.0/16", "pcx-1"), route("10.20.0.0/16", "pcx-1")
	both := []func(*testing.T, *sql.DB){peer("active"), routes("vpc-prod", subnet, there), routes("vpc-dev", subnet, back)}
	with := func(more ...func(*testing.T, *sql.DB)) []func(*testing.T, *sql.DB) {
		return append(both[:3:3], more...)
	}
	query := func(q string) func(*testing.T, *sql.DB) {
		return func(t *testing.T, db *sql.DB) { exec(t, db, q) }
	}

	for _, c := range []struct {
		name, cidr string
		setup      []func(*testing.T, *sql.DB)
		owners     []VPC
		unsure     []VPC
		unknown    bool
	}{
		{"this VPC", "10.20.0.0/16", nil, []VPC{prod}, nil, false},
		{"a part of this VPC", "10.20.10.0/24", nil, []VPC{prod}, nil, false},
		{"more than this VPC", "10.0.0.0/8", nil, []VPC{prod}, nil, true},
		{"nobody", "192.168.0.0/16", nil, nil, nil, true},
		{"another VPC, not connected", "10.10.0.0/16", nil, nil, nil, true},
		{"a second range of this VPC", "10.21.0.0/16", []func(*testing.T, *sql.DB){query(`DELETE FROM vpc WHERE vpc_id = 'vpc-prod'`),
			func(t *testing.T, db *sql.DB) { addVPC(t, db, "vpc-prod", "prod", "10.20.0.0/16", "10.21.0.0/16") }}, []VPC{prod}, nil, false},
		{"both ranges of this VPC together", "10.20.0.0/15", []func(*testing.T, *sql.DB){query(`DELETE FROM vpc WHERE vpc_id = 'vpc-prod'`),
			func(t *testing.T, db *sql.DB) { addVPC(t, db, "vpc-prod", "prod", "10.20.0.0/16", "10.21.0.0/16") }}, []VPC{prod}, nil, false},
		{"a range that this VPC gave back", "10.20.0.0/16", []func(*testing.T, *sql.DB){
			query(`UPDATE vpc SET cidr_block_association_set = replace(cidr_block_association_set, '"associated"', '"disassociated"')`)}, nil, nil, true},

		{"the lab: connected, routes both ways", "10.10.0.0/16", both, []VPC{dev}, nil, false},
		{"a part of it", "10.10.10.0/24", both, []VPC{dev}, nil, false},
		{"both, and more", "10.0.0.0/8", both, []VPC{dev, prod}, nil, true},
		{"everyone", "0.0.0.0/0", both, []VPC{dev, prod}, nil, true},
		{"this VPC, although it has a peering", "10.20.0.0/16", both, []VPC{prod}, nil, false},
		{"main route tables", "10.10.0.0/16", with(routes("vpc-prod", mainTab, there), routes("vpc-dev", mainTab, back)), []VPC{dev}, nil, false},
		{"a default route", "10.10.0.0/16", with(routes("vpc-prod", subnet, route("0.0.0.0/0", "pcx-1"))), []VPC{dev}, nil, false},
		{"no name", "10.10.0.0/16", with(query(`UPDATE vpc SET title = vpc_id WHERE vpc_id = 'vpc-dev'`)),
			[]VPC{{ID: "vpc-dev", Peering: "pcx-1", Account: "111122223333", Region: "us-east-1"}}, nil, false},
		{"the same peering, seen from two regions", "10.10.0.0/16", with(peer("active")), []VPC{dev}, nil, false},

		{"deleted", "10.10.0.0/16", with(query(`UPDATE vpc_peering_connection SET status_code = 'deleted', accepter_cidr_block_set = 'null'`)), nil, nil, true},
		{"pending", "10.10.0.0/16", with(query(`UPDATE vpc_peering_connection SET status_code = 'pending-acceptance', accepter_cidr_block_set = 'null'`)), nil, nil, true},
		{"a deleted peering beside the active one", "10.10.0.0/16", with(func(t *testing.T, db *sql.DB) {
			addPeering(t, db, "pcx-0", "deleted", "vpc-dev", "10.10.0.0/16", "vpc-prod", "10.20.0.0/16")
		}), []VPC{dev}, nil, false},
		{"no routes", "10.10.0.0/16", with(routes("vpc-prod", subnet), routes("vpc-dev", subnet)), nil, nil, true},
		{"no route there", "10.10.0.0/16", with(routes("vpc-prod", subnet)), nil, nil, true},
		{"no route back", "10.10.0.0/16", with(routes("vpc-dev", subnet)), nil, nil, true},
		{"a blackhole", "10.10.0.0/16", with(query(`UPDATE vpc_route_table SET routes = replace(routes, '"active"', '"blackhole"')`)), nil, nil, true},
		{"a route table that nothing uses", "10.10.0.0/16", with(routes("vpc-prod", "", there)), nil, nil, true},
		{"a route table of a gateway", "10.10.0.0/16", with(routes("vpc-prod", gateway, there)), nil, nil, true},
		{"a route to other addresses there", "10.10.0.0/24", with(routes("vpc-prod", subnet, route("10.10.9.0/24", "pcx-1"))), nil, nil, true},
		{"a way back to other addresses", "10.10.0.0/16", with(routes("vpc-dev", subnet, route("10.99.0.0/16", "pcx-1"))), nil, nil, true},
		{"a route through another peering", "10.10.0.0/16", with(routes("vpc-prod", subnet, route("10.10.0.0/16", "pcx-9"))), nil, nil, true},

		{"route tables on the other side not read", "10.10.0.0/16", with(query(`DELETE FROM vpc WHERE vpc_id = 'vpc-dev'`), query(`DELETE FROM vpc_route_table WHERE vpc_id = 'vpc-dev'`),
			query(`UPDATE vpc_peering_connection SET requester_owner_id = '444455556666', requester_region = 'eu-west-1'`)),
			nil, []VPC{{ID: "vpc-dev", Peering: "pcx-1", Account: "444455556666", Region: "eu-west-1"}}, true},
		{"the same, without a route there", "10.10.0.0/16", with(query(`DELETE FROM vpc_route_table WHERE vpc_id = 'vpc-dev'`), routes("vpc-prod", subnet)), nil, nil, true},
		{"a route to a prefix list", "10.10.0.0/16", with(routes("vpc-prod", subnet, route("pl-1", "pcx-1"))), nil, []VPC{dev}, true},
		{"a route to a prefix list, and a sure one", "10.10.0.0/16", with(routes("vpc-prod", subnet, route("pl-1", "pcx-1"), there)), []VPC{dev}, nil, false},
		{"this VPC isn't in the snapshot", "10.20.0.0/16", with(query(`DELETE FROM vpc WHERE vpc_id = 'vpc-prod'`)), nil, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newDB(t, "sg-1")
			addVPC(t, db, "vpc-dev", "dev", "10.10.0.0/16")
			addRoutes(t, db, "rtb-dev", "vpc-dev", subnet)
			for _, f := range c.setup {
				f(t, db)
			}
			exec(t, db, `UPDATE vpc_security_group SET ip_permissions = ?`, "["+permission("tcp", "22", c.cidr)+"]")
			if got := properties(t, db); got != open { // whoever has the range
				t.Errorf("fields %s", got)
			}
			want := Rule{Group: "sg-1", Protocol: "tcp", FromPort: 22, ToPort: 22, Range: c.cidr, Description: "from " + c.cidr, Owners: c.owners, Unsure: c.unsure, Unknown: c.unknown,
				Public: c.cidr == "0.0.0.0/0", Everyone: c.cidr == "0.0.0.0/0"}
			if got := run(t, db).Group(arn("sg-1")).SSH; !same(got, []Rule{want}) {
				t.Errorf("got  %+v\nwant [%+v]", got, want)
			}
		})
	}
}

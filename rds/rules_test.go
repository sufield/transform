package rds

import (
	"slices"
	"strings"
	"testing"
)

// What one rule says about port 3306, on its own.
func TestInbound(t *testing.T) {
	for _, c := range []struct {
		name, permission string
		want             Inbound
		reported         bool // the rule is listed in Rules
	}{
		{"anyone", permission("tcp", "3306", "0.0.0.0/0"), Anyone, true},
		{"anyone, IPv6", permission("tcp", "3306", "::/0"), Anyone, true},
		{"anyone, protocol number", permission("6", "3306", "0.0.0.0/0"), Anyone, true},
		{"anyone, all protocols", permission("-1", "", "0.0.0.0/0"), Anyone, true},
		{"anyone, all ports", permission("tcp", "0..65535", "0.0.0.0/0"), Anyone, true},
		{"anyone, port range", permission("tcp", "3000..4000", "0.0.0.0/0"), Anyone, true},
		{"first of a range", permission("tcp", "3306..4000", "0.0.0.0/0"), Anyone, true},
		{"last of a range", permission("tcp", "3000..3306", "0.0.0.0/0"), Anyone, true},
		{"below", permission("tcp", "0..3305", "0.0.0.0/0"), NoPublic, false},
		{"above", permission("tcp", "3307..65535", "0.0.0.0/0"), NoPublic, false},
		{"another protocol", permission("udp", "3306", "0.0.0.0/0"), NoPublic, false},
		{"ping", permission("icmp", "-1..-1", "0.0.0.0/0"), NoPublic, false},
		{"another protocol number", permission("50", "", "0.0.0.0/0"), NoPublic, false},

		{"public range", permission("tcp", "3306", "52.0.0.0/8"), SomePublic, true},
		{"one public address", permission("tcp", "3306", "203.0.113.7/32"), SomePublic, true},
		{"public range, IPv6", permission("tcp", "3306", "2600::/16"), SomePublic, true},
		{"half the internet", permission("tcp", "3306", "0.0.0.0/1"), SomePublic, true},
		{"private and public", permission("tcp", "3306", "172.0.0.0/8"), SomePublic, true},
		{"just wider than private", permission("tcp", "3306", "172.16.0.0/11"), SomePublic, true},
		{"next to private", permission("tcp", "3306", "172.32.0.0/16"), SomePublic, true},

		{"10.0.0.0/8", permission("tcp", "3306", "10.0.0.0/8"), NoPublic, true},
		{"172.16.0.0/16", permission("tcp", "3306", "172.16.0.0/16"), NoPublic, true},
		{"192.168.1.1/32", permission("tcp", "3306", "192.168.1.1/32"), NoPublic, true},
		{"shared address space", permission("tcp", "3306", "100.64.0.0/10"), NoPublic, true},
		{"private, IPv6", permission("tcp", "3306", "fd00::/8"), NoPublic, true},
		{"another group", permission("tcp", "3306", "sg-9"), NoPublic, true},

		{"prefix list", permission("tcp", "3306", "pl-1"), NotCertain, true},
		{"prefix list, other port", permission("tcp", "22", "pl-1"), NoPublic, false},
	} {
		db := newDB(t, "d")
		exec(t, db, `UPDATE vpc_security_group SET ip_permissions = ?`, "["+c.permission+"]")
		got := run(t, db).Database(arn("d"))
		if got.Inbound != c.want || (len(got.Rules) == 1) != c.reported || c.reported && got.Rules[0].Inbound != c.want {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
	}
}

// All groups count together: the widest answer that is sure wins, then the
// doubt. Each rule stays listed with its group and its own answer.
func TestAllGroupsTogether(t *testing.T) {
	private, public := permission("tcp", "3306", "10.0.0.0/8"), permission("tcp", "3306", "52.0.0.0/8")
	open, list := permission("tcp", "3000..4000", "0.0.0.0/0"), permission("tcp", "3306", "pl-1")
	for _, c := range []struct {
		name   string
		groups map[string]string // "" is a group that isn't in the snapshot
		want   Inbound
		rules  []Rule
	}{
		{"no rules", map[string]string{"sg-1": ""}, NoPublic, nil},
		{"private, then open", map[string]string{"sg-1": private, "sg-2": open}, Anyone, []Rule{
			{"sg-1", "tcp", 3306, 3306, "10.0.0.0/8", NoPublic}, {"sg-2", "tcp", 3000, 4000, "0.0.0.0/0", Anyone}}},
		{"open, then private", map[string]string{"sg-1": open, "sg-2": private}, Anyone, []Rule{
			{"sg-1", "tcp", 3000, 4000, "0.0.0.0/0", Anyone}, {"sg-2", "tcp", 3306, 3306, "10.0.0.0/8", NoPublic}}},
		{"all in one group", map[string]string{"sg-1": public + "," + open + "," + list}, Anyone, []Rule{
			{"sg-1", "tcp", 3000, 4000, "0.0.0.0/0", Anyone}, {"sg-1", "tcp", 3306, 3306, "52.0.0.0/8", SomePublic}, {"sg-1", "tcp", 3306, 3306, "pl-1", NotCertain}}},
		{"private, and a prefix list", map[string]string{"sg-1": private, "sg-2": list}, NotCertain, []Rule{
			{"sg-1", "tcp", 3306, 3306, "10.0.0.0/8", NoPublic}, {"sg-2", "tcp", 3306, 3306, "pl-1", NotCertain}}},
		{"a public range, and a prefix list", map[string]string{"sg-1": public, "sg-2": list}, SomePublic, []Rule{
			{"sg-1", "tcp", 3306, 3306, "52.0.0.0/8", SomePublic}, {"sg-2", "tcp", 3306, 3306, "pl-1", NotCertain}}},
		{"two ranges in one rule", map[string]string{"sg-1": permission("-1", "", "10.0.0.0/8", "::/0", "sg-1")}, Anyone, []Rule{
			{"sg-1", "-1", 0, 0, "10.0.0.0/8", NoPublic}, {"sg-1", "-1", 0, 0, "::/0", Anyone}, {"sg-1", "-1", 0, 0, "sg-1", NoPublic}}},
		{"only a group that isn't there", map[string]string{"sg-gone": "missing"}, NotCertain, []Rule{{Group: "sg-gone", Inbound: NotCertain}}},
		{"private, and a group that isn't there", map[string]string{"sg-1": private, "sg-gone": "missing"}, NotCertain, []Rule{
			{"sg-1", "tcp", 3306, 3306, "10.0.0.0/8", NoPublic}, {Group: "sg-gone", Inbound: NotCertain}}},
		{"open, and a group that isn't there", map[string]string{"sg-1": open, "sg-gone": "missing"}, Anyone, []Rule{
			{"sg-1", "tcp", 3000, 4000, "0.0.0.0/0", Anyone}, {Group: "sg-gone", Inbound: NotCertain}}},
	} {
		db := newDB(t, "d", "other")
		exec(t, db, `DELETE FROM vpc_security_group`)
		addGroup(t, db, "sg-unused", "["+open+"]") // in no database: changes nothing
		addGroup(t, db, "sg-other", "["+open+"]")
		exec(t, db, `UPDATE rds_db_instance SET vpc_security_groups = ? WHERE db_instance_identifier = 'other'`, groups("sg-other"))
		var ids []string
		for id, permissions := range c.groups {
			ids = append(ids, id)
			if permissions != "missing" {
				addGroup(t, db, id, "["+permissions+"]")
			}
		}
		exec(t, db, `UPDATE rds_db_instance SET vpc_security_groups = ? WHERE db_instance_identifier = 'd'`, groups(ids...))
		if got := run(t, db).Database(arn("d")); got.Inbound != c.want || !slices.Equal(got.Rules, c.rules) {
			t.Errorf("%s: %s %v, want %s %v", c.name, got.Inbound, got.Rules, c.want, c.rules)
		}
	}
}

// The port of an endpoint at AWS is the database's, also if it isn't the
// engine's usual one. The same row at another address has no known port.
func TestPortAtAWS(t *testing.T) {
	for address, port := range map[string]int{
		"d.abc.us-east-1.rds.amazonaws.com":     5555,
		"d.abc.us-gov-west-1.rds.amazonaws.com": 5555,
		"d.abc.rds.cn-north-1.amazonaws.com.cn": 5555,
		"127.0.0.1":                             0,
	} {
		for ports, atAWS := range map[string]Inbound{"5555": Anyone, "3306": NoPublic} {
			want := atAWS
			if port == 0 {
				want = NotCertain
			}
			db := newDB(t, "d")
			exec(t, db, `UPDATE vpc_security_group SET ip_permissions = ?`, "["+permission("tcp", ports, "0.0.0.0/0")+"]")
			exec(t, db, `UPDATE rds_db_instance SET endpoint_address = ?, endpoint_port = 5555`, address)
			got := run(t, db).Database(arn("d"))
			t.Logf("%s:5555, port %s open to 0.0.0.0/0: Port %d, %s", address, ports, got.Port, got.Inbound)
			if got.Port != port || got.Inbound != want {
				t.Errorf("%s, rule for %s: %+v, want port %d, %s", address, ports, got, port, want)
			}
		}
	}
}

// Without the port, a rule for some ports may or may not count. The local
// emulator reports a port of its own, behind an address that isn't at AWS.
func TestPortUnknown(t *testing.T) {
	for _, set := range []string{
		`endpoint_address = NULL, endpoint_port = NULL`, // being created
		`endpoint_port = 0`,
		`endpoint_address = '127.0.0.1', endpoint_port = 36817`,
		`endpoint_address = NULL`,
	} {
		for p, want := range map[string]Inbound{
			permission("tcp", "3306", "0.0.0.0/0"):     NotCertain,
			permission("tcp", "3306", "52.0.0.0/8"):    NotCertain,
			permission("tcp", "0..65535", "0.0.0.0/0"): Anyone,
			permission("-1", "", "0.0.0.0/0"):          Anyone,
			permission("udp", "3306", "0.0.0.0/0"):     NoPublic,
			permission("tcp", "3306", "10.0.0.0/8"):    NoPublic,
		} {
			db := newDB(t, "d")
			exec(t, db, `UPDATE vpc_security_group SET ip_permissions = ?`, "["+p+"]")
			exec(t, db, `UPDATE rds_db_instance SET `+set)
			got := run(t, db).Database(arn("d"))
			if got.Port != 0 || got.Inbound != want {
				t.Errorf("%s, %s: %+v, want %s", set, p, got, want)
			}
			if listed := strings.Contains(p, "tcp") || strings.Contains(p, "-1"); (len(got.Rules) == 1) != listed {
				t.Errorf("%s, %s: rules %v", set, p, got.Rules)
			}
		}
	}
}

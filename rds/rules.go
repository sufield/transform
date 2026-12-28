package rds

import "net/netip"

// Inbound is what the inbound rules of security groups say about the port of a
// database. Only the rules: whether the database can be reached also depends on
// PubliclyAccessible, the route tables and the network ACLs, and the snapshot
// has neither of the last two. So even Anyone doesn't prove that the internet
// can connect.
// https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html
type Inbound string

const (
	Anyone     Inbound = "anyone"      // every address: 0.0.0.0/0 or ::/0
	SomePublic Inbound = "some public" // a range that has public addresses
	NotCertain Inbound = "not certain" // a prefix list, a group that isn't in the snapshot, or an unknown port
	NoPublic   Inbound = "no public"   // only private ranges or other security groups, or no rule
)

// width orders the answers. What is sure to be public comes before a doubt.
var width = map[Inbound]int{NoPublic: 0, NotCertain: 1, SomePublic: 2, Anyone: 3}

// Rule is one inbound rule that counts, or may count, for the port of a database.
type Rule struct {
	Group    string // the security group
	Protocol string // "tcp", or "-1" for all; "" if Group isn't in the snapshot, and then the rest is empty too
	FromPort int    // both 0 if Protocol is "-1"
	ToPort   int
	Peer     string  // who it lets in: a CIDR range, a prefix list (pl-) or a security group (sg-)
	Inbound  Inbound // what this rule says on its own
}

// private are the ranges that the internet doesn't route.
var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// covers reports whether r counts for port, and if that is sure. Port 0 is
// unknown: then only a rule for all ports is sure.
func (r Rule) covers(port int) (counts, sure bool) {
	switch {
	case r.Protocol == "-1":
		return true, true
	case r.Protocol != "tcp": // every RDS engine speaks TCP
		return false, true
	case port == 0:
		return true, r.FromPort == 0 && r.ToPort == 65535
	}
	return r.FromPort <= port && port <= r.ToPort, true
}

// says reads the peer of r. ok is false if it isn't one that AWS writes.
func (r Rule) says() (in Inbound, ok bool) {
	switch r.Peer[:min(3, len(r.Peer))] {
	case "sg-":
		return NoPublic, true
	case "pl-":
		return NotCertain, true
	}
	p, err := netip.ParsePrefix(r.Peer)
	if err != nil {
		return "", false
	}
	if p.Bits() == 0 {
		return Anyone, true
	}
	for _, in := range private {
		if in.Bits() <= p.Bits() && in.Contains(p.Addr()) {
			return NoPublic, true
		}
	}
	return SomePublic, true
}

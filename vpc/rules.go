package vpc

import (
	"net/netip"
	"slices"
)

// Rule is one inbound rule that opens port 22 to a range, as EC2 has it: these values name exactly this rule, to revoke it or to add it again.
type Rule struct {
	Group       string // the security group
	Protocol    string // "tcp", or "-1" for all
	FromPort    int    // both 0 if Protocol is "-1"
	ToPort      int
	Range       string // who it lets in
	Description string // "" if it has none

	Public   bool // the range has public addresses too
	Everyone bool // it is 0.0.0.0/0 or ::/0, the whole internet

	// Whose range it is. One range can belong to several VPCs, and partly to
	// nobody that the snapshot shows.
	Owners  []VPC // the group's own VPC, and those that are connected to it
	Unsure  []VPC // they have an active peering, but not every route could be read
	Unknown bool  // a part of the range, or all of it, belongs to none of Owners
}

// VPC is one whose addresses are in a Rule's range.
type VPC struct {
	ID      string
	Name    string // its Name tag, "" if it has none or isn't in the snapshot
	Peering string // what connects it to the group's VPC, "" if it is that VPC; then Account and Region are empty too
	Account string
	Region  string
}

// private are the ranges of RFC 1918, the ones that
// CTL.EC2.SG.SSH.INTERNAL.CIDR.001 names.
var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
}

// private6 are the IPv6 ranges that the internet doesn't route.
var private6 = []netip.Prefix{netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10")}

// within reports whether one of ranges holds all of p.
func within(p netip.Prefix, ranges []netip.Prefix) bool {
	return slices.ContainsFunc(ranges, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) })
}

// covered reports whether ranges together hold all of p, an IPv4 range.
func covered(p netip.Prefix, ranges []netip.Prefix) bool {
	if within(p, ranges) {
		return true
	}
	if !slices.ContainsFunc(ranges, p.Overlaps) {
		return false
	}
	// A range that overlaps p without holding it is smaller, so p can be halved.
	low, bits := p.Masked().Addr().As4(), p.Bits()
	high := low
	high[bits/8] |= 0x80 >> (bits % 8)
	return covered(netip.PrefixFrom(netip.AddrFrom4(low), bits+1), ranges) && covered(netip.PrefixFrom(netip.AddrFrom4(high), bits+1), ranges)
}

// addresses is one row of addresses.sql. there and back are not valid if
// nobody knows where that route leads.
type addresses struct {
	owner                  VPC
	cidr, own, there, back netip.Prefix
}

// whose tells who has the addresses in p, seen from the VPC that all belong to.
// shortcut: a more specific route that leads elsewhere isn't noticed; compare all
// routes of each table if that matters.
func whose(p netip.Prefix, all []addresses) (owners, unsure []VPC, unknown bool) {
	var known []netip.Prefix
	for _, a := range all {
		if !a.cidr.Overlaps(p) {
			continue
		}
		if a.owner.Peering != "" {
			if a.there.IsValid() && !(a.there.Overlaps(p) && a.there.Overlaps(a.cidr)) || a.back.IsValid() && !a.back.Overlaps(a.own) {
				continue
			}
			if !a.there.IsValid() || !a.back.IsValid() {
				if !slices.Contains(unsure, a.owner) {
					unsure = append(unsure, a.owner)
				}
				continue
			}
		}
		known = append(known, a.cidr)
		if !slices.Contains(owners, a.owner) {
			owners = append(owners, a.owner)
		}
	}
	unsure = slices.DeleteFunc(unsure, func(v VPC) bool { return slices.Contains(owners, v) })
	if len(unsure) == 0 {
		unsure = nil
	}
	return owners, unsure, !covered(p, known)
}

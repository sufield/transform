package vpc

import (
	"context"
	"database/sql"
	_ "embed"
	"io"
	"net/netip"
	"slices"
	"strings"

	"github.com/sufield/transform"
	"github.com/sufield/transform/internal/sgrule"
)

var (
	//go:embed transform.sql
	transformSQL string
	//go:embed addresses.sql
	addressesSQL string
)

const sshPort = 22

// Options tunes Transform.
type Options struct {
	ToolVersion string // the transform build, written as generated_by.tool_version; empty omits it
	CollectedBy string // ARN of the credentials that collected the snapshot, written as generated_by.collected_by; empty omits it
}

// Group is what the observation doesn't say about one security group.
type Group struct {
	SSH []Rule // every rule that opens port 22 to a range with private IPv4 addresses

	// IPv6 is every rule that opens port 22 to an IPv6 range, such as ::/0. None
	// of them sets ssh_from_internal_cidr, so a group without a finding isn't
	// fine if it has one. The IPv6 ranges of VPCs aren't read, so nobody owns them.
	IPv6 []Rule

	// PrefixLists are those that a rule lets in on port 22. The snapshot doesn't
	// have their ranges. If SSH is empty, they are why ssh_from_internal_cidr is
	// not in the observation.
	PrefixLists []string
}

// Snapshot is the transformed observation.
type Snapshot struct {
	CapturedAt  string
	AccountID   string
	ToolVersion string
	CollectedBy string

	assets []transform.Asset
	groups map[string]Group
}

// Transform reads the snapshot and maps every security group. A missing or
// unknown value is an input ContractError naming each group, VPC, peering or
// route table.
func Transform(ctx context.Context, db *sql.DB, opt Options) (*Snapshot, error) {
	meta, err := CheckSchema(ctx, db)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, sgrule.SQL+transformSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	snap := &Snapshot{CapturedAt: meta.CapturedAt, AccountID: meta.AccountID, ToolVersion: opt.ToolVersion, CollectedBy: opt.CollectedBy,
		assets: []transform.Asset{}, groups: map[string]Group{}}
	var bad transform.Violations
	var arns []string
	vpcOf := map[string]string{} // group ARN to its VPC
	for rows.Next() {
		var arn, group, vpc, protocol, peer, description, code, message sql.NullString
		var from, to sql.NullInt64
		if err := rows.Scan(&arn, &group, &vpc, &protocol, &from, &to, &peer, &description, &code, &message); err != nil {
			return nil, err
		}
		if code.Valid {
			bad.Add(code.String, "%s", message.String)
			continue
		}
		g, seen := snap.groups[arn.String]
		if !seen {
			arns = append(arns, arn.String)
			vpcOf[arn.String] = vpc.String
		}
		if protocol.Valid {
			counts, _ := sgrule.Covers(protocol.String, int(from.Int64), int(to.Int64), sshPort)
			switch {
			case strings.HasPrefix(peer.String, "sg-"):
			case strings.HasPrefix(peer.String, "pl-"):
				if counts && !slices.Contains(g.PrefixLists, peer.String) {
					g.PrefixLists = append(g.PrefixLists, peer.String)
				}
			default:
				p, err := netip.ParsePrefix(peer.String)
				if err != nil {
					bad.Add("E_RULE_UNREADABLE", "%s: an inbound rule lets in %q, which is not a range", group.String, peer.String)
					continue
				}
				if !counts {
					continue
				}
				r := Rule{Group: group.String, Protocol: protocol.String, FromPort: int(from.Int64), ToPort: int(to.Int64),
					Range: peer.String, Description: description.String, Everyone: p.Bits() == 0}
				if p.Addr().Is6() {
					r.Public, r.Unknown = !within(p, private6), true
					g.IPv6 = append(g.IPv6, r)
				} else if slices.ContainsFunc(private, p.Overlaps) {
					r.Public = !within(p, private)
					g.SSH = append(g.SSH, r)
				}
			}
		}
		snap.groups[arn.String] = g
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := bad.Err("input", inputContract); err != nil {
		return nil, err // every bad row, not only the first
	}
	around, err := readAddresses(ctx, db)
	if err != nil {
		return nil, err
	}
	for _, arn := range arns {
		g := snap.groups[arn]
		for i := range g.SSH {
			r := &g.SSH[i]
			r.Owners, r.Unsure, r.Unknown = whose(netip.MustParsePrefix(r.Range), around[vpcOf[arn]])
		}
		snap.assets = append(snap.assets, asset(arn, g))
	}
	return snap, nil
}

// readAddresses returns the rows of addresses.sql for each VPC.
func readAddresses(ctx context.Context, db *sql.DB) (map[string][]addresses, error) {
	rows, err := db.QueryContext(ctx, addressesSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := map[string][]addresses{}
	var bad transform.Violations
	for rows.Next() {
		var vpc, cidr, own, there, back string
		var a addresses
		if err := rows.Scan(&vpc, &a.owner.ID, &a.owner.Name, &a.owner.Peering, &a.owner.Account, &a.owner.Region, &cidr, &own, &there, &back); err != nil {
			return nil, err
		}
		parse := func(s, code, from string) netip.Prefix {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				bad.Add(code, "%s: %q is not a range", from, s)
			}
			return p
		}
		route := func(s string) netip.Prefix {
			if s == "" || strings.HasPrefix(s, "pl-") {
				return netip.Prefix{}
			}
			return parse(s, "E_ROUTES_UNKNOWN", "a route through "+a.owner.Peering)
		}
		if a.owner.Peering == "" {
			a.cidr = parse(cidr, "E_VPC_RANGES_UNKNOWN", vpc)
		} else {
			a.cidr, a.own = parse(cidr, "E_PEERING_UNKNOWN", a.owner.Peering), parse(own, "E_PEERING_UNKNOWN", a.owner.Peering)
			a.there, a.back = route(there), route(back)
		}
		all[vpc] = append(all[vpc], a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(bad, func(a, b transform.Violation) int { return strings.Compare(a.Message, b.Message) })
	bad = slices.Compact(bad) // a range can be in several rows
	return all, bad.Err("input", inputContract)
}

// asset is one security group. ssh_from_internal_cidr is left out if no range has
// private addresses but a prefix list may have one.
func asset(arn string, g Group) transform.Asset {
	group := map[string]any{}
	if len(g.SSH) > 0 || len(g.PrefixLists) == 0 {
		group["ssh_from_internal_cidr"] = len(g.SSH) > 0
	}
	return transform.Asset{ID: arn, Type: "aws_ec2_security_group", Vendor: "aws",
		Properties: map[string]any{"network": map[string]any{
			"kind":           "security_group",
			"security_group": group,
		}}}
}

// Group returns what the snapshot says about one security group beside the
// observation, or the zero value if it isn't in the snapshot.
func (s *Snapshot) Group(arn string) Group { return s.groups[arn] }

// Reader returns the snapshot as obs.v0.1 JSON, for stave.Apply.
func (s *Snapshot) Reader() (io.Reader, error) {
	return transform.Observation(s.CapturedAt, transform.GeneratedBy{
		SourceType: "steampipe.sqlite", Tool: "vpc-transform", Provider: "aws", ToolVersion: s.ToolVersion, CollectedBy: s.CollectedBy,
	}, s.assets)
}

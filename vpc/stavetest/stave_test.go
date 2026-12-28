// Package stavetest checks what Stave concludes from vpc's output.
package stavetest

import (
	"bytes"
	"database/sql"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform"
	"github.com/sufield/transform/vpc"
	_ "modernc.org/sqlite"
)

const (
	ssh = "CTL.EC2.SG.SSH.INTERNAL.CIDR.001"

	// What Steampipe returned for CloudGoat's vpc_peering_overexposed on the
	// emulator: its three groups, and the default group of each VPC.
	prodVPC = "vpc-00000000000000150"
	devVPC  = "vpc-00000000000000158"
	prod    = "sg-0000000000000016b"
	dev     = "sg-00000000000000166"
	db      = "sg-0000000000000016e"
	prodDef = "sg-00000000000000155"
	devDef  = "sg-0000000000000015d"
	def     = "sg-00000000000000013"
	extra   = "sg-00000000000000195"

	https = `{"FromPort":443,"IpProtocol":"tcp","IpRanges":[{"CidrIp":"10.10.0.0/16","Description":null}],"Ipv6Ranges":[],"PrefixListIds":[],"ToPort":443,"UserIdGroupPairs":[]}`
	from  = `{"FromPort":22,"IpProtocol":"tcp","IpRanges":[{"CidrIp":"10.10.0.0/16","Description":null}],"Ipv6Ranges":[],"PrefixListIds":[],"ToPort":22,"UserIdGroupPairs":[]}`

	// A group that was made beside the lab: a wide rule with a description, and
	// a port range from this VPC, a security group and a prefix list.
	wide = `{"FromPort":null,"IpProtocol":"-1","IpRanges":[{"CidrIp":"10.0.0.0/8","Description":"all from inside"}],"Ipv6Ranges":[],"PrefixListIds":[],"ToPort":null,"UserIdGroupPairs":[]}`
	some = `{"FromPort":20,"IpProtocol":"tcp","IpRanges":[{"CidrIp":"10.20.0.0/16","Description":null}],"Ipv6Ranges":[],"PrefixListIds":[{"Description":null,"PrefixListId":"pl-00000000000000197"}],"ToPort":30,"UserIdGroupPairs":[{"Description":null,"GroupId":"sg-0000000000000016b","GroupName":null,"PeeringStatus":null,"UserId":"000000000000","VpcId":null,"VpcPeeringConnectionId":null}]}`
	// not from the emulator: SSH from every IPv6 address, and the group above
	// without the range
	everyone6 = `{"FromPort":22,"IpProtocol":"tcp","IpRanges":[],"Ipv6Ranges":[{"CidrIpv6":"::/0","Description":null}],"PrefixListIds":[],"ToPort":22,"UserIdGroupPairs":[]}`
	list      = `{"FromPort":20,"IpProtocol":"tcp","IpRanges":[],"Ipv6Ranges":[],"PrefixListIds":[{"Description":null,"PrefixListId":"pl-00000000000000197"}],"ToPort":30,"UserIdGroupPairs":[]}`
)

func arn(id string) string { return "arn:aws:ec2:us-east-1:000000000000:security-group/" + id }

func group(id, vpcID, rules string) string {
	return fmt.Sprintf(`INSERT INTO vpc_security_group (group_id, arn, account_id, region, vpc_id, ip_permissions) VALUES ('%s', '%s', '000000000000', 'us-east-1', '%s', '[%s]');`, id, arn(id), vpcID, rules)
}

func defaultGroup(id, vpcID string) string {
	return group(id, vpcID, `{"FromPort":null,"IpProtocol":"-1","IpRanges":[],"Ipv6Ranges":[],"PrefixListIds":[],"ToPort":null,"UserIdGroupPairs":[{"Description":null,"GroupId":"`+id+`","GroupName":null,"PeeringStatus":null,"UserId":"000000000000","VpcId":null,"VpcPeeringConnectionId":null}]}`)
}

func network(id, title, cidr string) string {
	return fmt.Sprintf(`INSERT INTO vpc (vpc_id, title, cidr_block_association_set) VALUES ('%s', '%s', '[{"AssociationId":"vpc-cidr-assoc-1","CidrBlock":"%s","CidrBlockState":{"State":"associated","StatusMessage":null}}]');`, id, title, cidr)
}

func routes(id, vpcID, association, cidr, route string) string {
	return fmt.Sprintf(`INSERT INTO vpc_route_table (route_table_id, vpc_id, associations, routes) VALUES ('%s', '%s', '[{"AssociationState":{"State":"associated","StatusMessage":null},"GatewayId":null,%s}]',
		'[{"DestinationCidrBlock":"%s","GatewayId":"local","Origin":"CreateRouteTable","State":"active","VpcPeeringConnectionId":null}%s]');`, id, vpcID, association, cidr, route)
}

func through(cidr, state, peering string) string {
	return `,{"DestinationCidrBlock":"` + cidr + `","GatewayId":null,"Origin":"CreateRoute","State":"` + state + `","VpcPeeringConnectionId":"` + peering + `"}`
}

func peering(id, status, to, toRanges, from, fromRanges string) string {
	return fmt.Sprintf(`INSERT INTO vpc_peering_connection (id, status_code, requester_vpc_id, requester_owner_id, requester_region, requester_cidr_block_set, accepter_vpc_id, accepter_owner_id, accepter_region, accepter_cidr_block_set)
		VALUES ('%s', '%s', '%s', '000000000000', 'us-east-1', '%s', '%s', '000000000000', 'us-east-1', '%s');`, id, status, from, fromRanges, to, toRanges)
}

var (
	others = group(dev, devVPC, strings.Replace(from, "10.10.0.0/16", "203.0.113.10/32", 1)) +
		group(db, prodVPC, `{"FromPort":3306,"IpProtocol":"tcp","IpRanges":[{"CidrIp":"10.20.10.0/24","Description":null}],"Ipv6Ranges":[],"PrefixListIds":[],"ToPort":3306,"UserIdGroupPairs":[]}`) +
		defaultGroup(prodDef, prodVPC) + defaultGroup(devDef, devVPC) + defaultGroup(def, "vpc-00000000000000001")
	networks = network(devVPC, "dev-vpc-labprobe1", "10.10.0.0/16") + network(prodVPC, "prod-vpc-labprobe1", "10.20.0.0/16") + network("vpc-00000000000000001", "vpc-00000000000000001", "172.31.0.0/16")
	// Prod's main table is from the emulator too, after a peering with a third
	// VPC was made and deleted; a fourth was only asked.
	connected = peering("pcx-0000000000000016d", "active", prodVPC, `[{"CidrBlock":"10.20.0.0/16"}]`, devVPC, `[{"CidrBlock":"10.10.0.0/16"}]`) +
		peering("pcx-00000000000000194", "deleted", "vpc-00000000000000182", "null", prodVPC, `[{"CidrBlock":"10.20.0.0/16"}]`) +
		peering("pcx-00000000000000193", "pending-acceptance", "vpc-0000000000000017a", "null", prodVPC, `[{"CidrBlock":"10.20.0.0/16"}]`) +
		routes("rtb-00000000000000168", devVPC, `"Main":false,"SubnetId":"subnet-00000000000000169"`, "10.10.0.0/16", through("10.20.0.0/16", "active", "pcx-0000000000000016d")) +
		routes("rtb-0000000000000015b", devVPC, `"Main":true,"SubnetId":null`, "10.10.0.0/16", "") +
		routes("rtb-00000000000000161", prodVPC, `"Main":false,"SubnetId":"subnet-00000000000000164"`, "10.20.0.0/16", through("10.10.0.0/16", "active", "pcx-0000000000000016d")) +
		routes("rtb-00000000000000153", prodVPC, `"Main":true,"SubnetId":null`, "10.20.0.0/16", through("10.40.0.0/16", "blackhole", "pcx-00000000000000194")) +
		routes("rtb-00000000000000005", "vpc-00000000000000001", `"Main":true,"SubnetId":null`, "172.31.0.0/16", "")
	lab = others + networks + connected
)

func newDB(t *testing.T, fixture string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	ddl := vpc.MetaDDL("main")
	for table, cols := range vpc.Tables {
		if table != "_snapshot_meta" {
			ddl += ";CREATE TABLE " + table + " (" + strings.Join(cols, ", ") + ")"
		}
	}
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-28T00:00:00Z', '000000000000', 'test', ?)`, vpc.SchemaVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(fixture); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestFindings(t *testing.T) {
	devSide := vpc.VPC{ID: devVPC, Name: "dev-vpc-labprobe1", Peering: "pcx-0000000000000016d", Account: "000000000000", Region: "us-east-1"}
	prodSide := vpc.VPC{ID: prodVPC, Name: "prod-vpc-labprobe1"}
	rule := vpc.Rule{Group: prod, Protocol: "tcp", FromPort: 22, ToPort: 22, Range: "10.10.0.0/16", Owners: []vpc.VPC{devSide}}
	for _, c := range []struct {
		name, fixture string
		want          []string // groups with a finding
		undecided     []string // groups where Stave can't tell
		groups        map[string]vpc.Group
	}{
		{"the lab", lab + group(prod, prodVPC, https+","+from), []string{prod}, nil,
			map[string]vpc.Group{prod: {SSH: []vpc.Rule{rule}}, dev: {}, db: {}, prodDef: {}, devDef: {}, def: {}}},
		{"the lab without the rule for port 22", lab + group(prod, prodVPC, https), nil, nil, map[string]vpc.Group{prod: {}}},
		{"wide rules", lab + group(prod, prodVPC, https) + group(extra, prodVPC, wide+","+some), []string{extra}, nil,
			map[string]vpc.Group{extra: {PrefixLists: []string{"pl-00000000000000197"}, SSH: []vpc.Rule{
				{Group: extra, Protocol: "-1", Range: "10.0.0.0/8", Description: "all from inside", Owners: []vpc.VPC{prodSide, devSide}, Unknown: true},
				{Group: extra, Protocol: "tcp", FromPort: 20, ToPort: 30, Range: "10.20.0.0/16", Owners: []vpc.VPC{prodSide}}}}}},
		{"open to everyone", lab + group(prod, prodVPC, https) + group(extra, prodVPC, strings.Replace(from, "10.10.0.0/16", "0.0.0.0/0", 1)), []string{extra}, nil,
			map[string]vpc.Group{extra: {SSH: []vpc.Rule{{Group: extra, Protocol: "tcp", FromPort: 22, ToPort: 22, Range: "0.0.0.0/0", Public: true, Everyone: true,
				Owners: []vpc.VPC{prodSide, devSide}, Unknown: true}}}}},
		// no finding, but the caller sees the rule
		{"open to everyone, only IPv6", lab + group(prod, prodVPC, https) + group(extra, prodVPC, everyone6), nil, nil,
			map[string]vpc.Group{extra: {IPv6: []vpc.Rule{{Group: extra, Protocol: "tcp", FromPort: 22, ToPort: 22, Range: "::/0", Public: true, Everyone: true, Unknown: true}}}}},
		{"only a prefix list", lab + group(prod, prodVPC, https) + group(extra, prodVPC, list), nil, []string{extra},
			map[string]vpc.Group{extra: {PrefixLists: []string{"pl-00000000000000197"}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := newDB(t, c.fixture)
			captured, err := vpc.Captured(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "CapturedVPC"), captured)
			snap, err := vpc.Transform(ctx, db, vpc.Options{CollectedBy: "arn:aws:iam::000000000000:user/reader"})
			if err != nil {
				t.Fatal(err)
			}
			r, err := snap.Reader()
			if err != nil {
				t.Fatal(err)
			}
			obs, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if err := vpc.CheckOutput(ctx, db, obs); err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "VPCSnapshot"), obs)
			validateAssets(t, obs)
			t.Logf("%s", obs)
			for id, want := range c.groups {
				if got := snap.Group(arn(id)); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: %+v, want %+v", id, got, want)
				}
			}

			a, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), EvalTime: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatal(err)
			}
			// Every finding, also of other controls: there are none.
			var got, want, undecided, others []string
			for _, f := range a.Findings {
				got = append(got, string(f.ControlID)+" "+string(f.AssetID))
			}
			for _, id := range c.want {
				want = append(want, ssh+" "+arn(id))
			}
			for _, f := range a.Indeterminate {
				if f.ControlID == ssh {
					undecided = append(undecided, strings.TrimPrefix(string(f.AssetID), arn("")))
				} else {
					others = append(others, string(f.ControlID))
				}
			}
			if !slices.Equal(got, want) || len(a.ChainFindings) > 0 {
				t.Errorf("findings %v, want %v; chains %v, want none", got, want, a.ChainFindings)
			}
			if !slices.Equal(undecided, c.undecided) {
				t.Errorf("undecided %v, want %v", undecided, c.undecided)
			}
			slices.Sort(others)
			others = slices.Compact(others)
			t.Logf("findings: %v; %d other controls are undecided: %s", got, len(others), strings.Join(others, " "))
		})
	}
}

func TestInputErrors(t *testing.T) {
	for _, c := range []struct{ name, change, code, id string }{
		{"rules not read", `UPDATE vpc_security_group SET ip_permissions = NULL WHERE group_id = '` + prod + `'`, "E_RULES_UNKNOWN", prod},
		{"no VPC", `UPDATE vpc_security_group SET vpc_id = NULL WHERE group_id = '` + prod + `'`, "E_GROUP_VPC_UNKNOWN", prod},
		{"no status", `UPDATE vpc_peering_connection SET status_code = NULL WHERE id LIKE '%16d'`, "E_PEERING_UNKNOWN", "pcx-0000000000000016d"},
	} {
		t.Run(c.name, func(t *testing.T) {
			snap, err := vpc.Transform(t.Context(), newDB(t, lab+group(prod, prodVPC, https+","+from)+c.change), vpc.Options{})
			if snap != nil || transform.ExitCode(err) != transform.ExitInputError {
				t.Fatalf("want an input error, got %v", err)
			}
			if msg := err.Error(); !strings.Contains(msg, c.id) || !strings.Contains(msg, c.code) || strings.Contains(msg, dev) {
				t.Errorf("want only %s with %s: %s", c.id, c.code, msg)
			}
			t.Log(err)
		})
	}
}

func compile(t *testing.T, raw []byte, ref string) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("schema.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("schema.json" + ref)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func contractSchema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	return compile(t, vpc.PipelineSchema, "#/$defs/"+name)
}

func validate(t *testing.T, s *jsonschema.Schema, doc []byte) {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(v); err != nil {
		t.Errorf("%v\n%s", err, doc)
	}
}

// validateAssets checks each group against Stave's own aws_ec2_security_group
// schema.
func validateAssets(t *testing.T, obs []byte) {
	t.Helper()
	dir, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/sufield/stave").Output()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "internal/schemas/observation/v1/asset-types/aws_ec2_security_group.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := compile(t, raw, "")
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(obs))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range doc.(map[string]any)["assets"].([]any) {
		if err := s.Validate(a.(map[string]any)["properties"]); err != nil {
			t.Errorf("Stave's aws_ec2_security_group schema: %v", err)
		}
	}
}

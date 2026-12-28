// Package stavetest checks what Stave concludes from rds's output.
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
	"github.com/sufield/transform/rds"
	_ "modernc.org/sqlite"
)

const (
	public  = "CTL.RDS.PUBLIC.001"
	encrypt = "CTL.RDS.ENCRYPT.001"
	// reported wherever storage_encrypted is left out
	incomplete = "CTL.RDS.INCOMPLETE.001"

	// What Steampipe returned for TerraGoat's database on the emulator, before
	// and after modify-db-instance --no-publicly-accessible, for its security
	// group, and for an encrypted PostgreSQL and an Aurora instance beside it.
	// Aurora's own group was not among the groups that Steampipe returned.
	lab    = "rds-000000000000-acme-dev"
	fine   = "p-port"
	aurora = "p-aur-1"

	labGroup    = `[{"Status":"active","VpcSecurityGroupId":"sg-0000000000000016f"}]`
	labRules    = `[{"FromPort":3306,"IpProtocol":"tcp","IpRanges":[{"CidrIp":"172.16.0.0/16","Description":null}],"Ipv6Ranges":[],"PrefixListIds":[],"ToPort":3306,"UserIdGroupPairs":[]}]`
	auroraGroup = `[{"Status":"active","VpcSecurityGroupId":"sg-d6ada7e0a9b9e3957"}]`

	// A rule that Steampipe returned for another group: open to everyone on a
	// range of ports.
	openRules = `[{"FromPort":3000,"IpProtocol":"tcp","IpRanges":[{"CidrIp":"0.0.0.0/0","Description":"d"},{"CidrIp":"10.0.0.0/8","Description":null}],"Ipv6Ranges":[{"CidrIpv6":"::/0","Description":null}],"PrefixListIds":[],"ToPort":4000,"UserIdGroupPairs":[]}]`
)

var (
	before = row(lab, "mysql", "NULL", 36817, 1, 0, labGroup)
	after  = row(lab, "mysql", "NULL", 36817, 0, 0, labGroup)
	good   = row(fine, "postgres", "NULL", 43347, 0, 1, labGroup)
	member = row(aurora, "aurora-mysql", "'p-aur'", 36499, 0, 0, auroraGroup)
	// not from the emulator: the same instance, public, and then also encrypted
	publicMember    = row(aurora, "aurora-mysql", "'p-aur'", 36499, 1, 0, auroraGroup)
	encryptedMember = row(aurora, "aurora-mysql", "'p-aur'", 36499, 1, 1, auroraGroup)
)

func arn(name string) string { return "arn:aws:rds:us-west-2:000000000000:db:" + name }

func row(name, engine, cluster string, port, public, encrypted int, groups string) string {
	return fmt.Sprintf(`INSERT INTO rds_db_instance (db_instance_identifier, arn, account_id, region, engine, db_cluster_identifier, endpoint_address, endpoint_port, publicly_accessible, storage_encrypted, vpc_security_groups)
		VALUES ('%s', '%s', '000000000000', 'us-west-2', '%s', %s, '127.0.0.1', %d, %d, %d, '%s');`, name, arn(name), engine, cluster, port, public, encrypted, groups)
}

func group(id, rules string) string {
	return `INSERT INTO vpc_security_group (group_id, ip_permissions) VALUES ('` + id + `', '` + rules + `');`
}

func newDB(t *testing.T, fixture string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	ddl := "CREATE TABLE rds_db_instance (" + strings.Join(rds.Tables["rds_db_instance"], ", ") + ");" +
		"CREATE TABLE vpc_security_group (" + strings.Join(rds.Tables["vpc_security_group"], ", ") + ");" + rds.MetaDDL("main")
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-28T00:00:00Z', '000000000000', 'test', ?)`, rds.SchemaVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(fixture); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestFindings(t *testing.T) {
	const sg = "sg-0000000000000016f"
	inVPC := rds.Rule{Group: sg, Protocol: "tcp", FromPort: 3306, ToPort: 3306, Peer: "172.16.0.0/16", Inbound: rds.NoPublic}
	unseen := []rds.Rule{{Group: "sg-d6ada7e0a9b9e3957", Inbound: rds.NotCertain}}
	for _, c := range []struct {
		name, fixture string
		assets        []string // databases in the output
		want          []string // findings, as control and database
		undecided     []string // the same for public and encrypt, if Stave can't tell
		databases     map[string]rds.Database
	}{
		{"the lab, beside a database that is fine", before + good + group(sg, labRules), []string{fine, lab},
			[]string{encrypt + " " + lab, public + " " + lab}, nil,
			map[string]rds.Database{lab: {Engine: "mysql", Inbound: rds.NoPublic, Rules: []rds.Rule{inVPC}}}},
		{"the lab after the fix", after + good + group(sg, labRules), []string{fine, lab},
			[]string{encrypt + " " + lab}, nil,
			map[string]rds.Database{lab: {Engine: "mysql", Inbound: rds.NoPublic, Rules: []rds.Rule{inVPC}}}},
		// neither a finding nor a pass of encrypt: it may have a key that AWS owns
		{"an Aurora instance", member + group(sg, labRules), []string{aurora}, []string{incomplete + " " + aurora}, []string{encrypt + " " + aurora},
			map[string]rds.Database{aurora: {Engine: "aurora-mysql", Cluster: "p-aur", MaybeAWSOwnedKey: true, Inbound: rds.NotCertain, Rules: unseen}}},
		{"a public Aurora instance", publicMember + group(sg, labRules), []string{aurora}, []string{incomplete + " " + aurora, public + " " + aurora}, []string{encrypt + " " + aurora},
			map[string]rds.Database{aurora: {Engine: "aurora-mysql", Cluster: "p-aur", MaybeAWSOwnedKey: true, Inbound: rds.NotCertain, Rules: unseen}}},
		{"a public Aurora instance, surely encrypted", encryptedMember + group(sg, labRules), []string{aurora}, []string{public + " " + aurora}, nil,
			map[string]rds.Database{aurora: {Engine: "aurora-mysql", Cluster: "p-aur", Inbound: rds.NotCertain, Rules: unseen}}},
		// the emulator's port isn't the database's: not certain, never "no public"
		{"open to everyone on some ports", before + group(sg, openRules), []string{lab},
			[]string{encrypt + " " + lab, public + " " + lab}, nil,
			map[string]rds.Database{lab: {Engine: "mysql", Inbound: rds.NotCertain, Rules: []rds.Rule{
				{Group: sg, Protocol: "tcp", FromPort: 3000, ToPort: 4000, Peer: "0.0.0.0/0", Inbound: rds.NotCertain},
				{Group: sg, Protocol: "tcp", FromPort: 3000, ToPort: 4000, Peer: "10.0.0.0/8", Inbound: rds.NoPublic},
				{Group: sg, Protocol: "tcp", FromPort: 3000, ToPort: 4000, Peer: "::/0", Inbound: rds.NotCertain}}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := newDB(t, c.fixture)
			captured, err := rds.Captured(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "CapturedRDS"), captured)
			snap, err := rds.Transform(ctx, db, rds.Options{CollectedBy: "arn:aws:iam::000000000000:user/reader"})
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
			if err := rds.CheckOutput(ctx, db, obs); err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "RDSSnapshot"), obs)
			validateAssets(t, obs, c.assets)
			t.Logf("%s", obs)
			for name, want := range c.databases {
				if got := snap.Database(arn(name)); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: %+v, want %+v", name, got, want)
				}
			}

			a, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), EvalTime: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatal(err)
			}
			id := func(assetID string) string { return strings.TrimPrefix(assetID, arn("")) }
			var got, chains []string
			for _, f := range a.Findings {
				got = append(got, string(f.ControlID)+" "+id(string(f.AssetID)))
			}
			for _, f := range a.ChainFindings {
				chains = append(chains, string(f.ChainID)+" "+id(string(f.AssetID)))
			}
			// Stave keeps these apart from the findings and from the passes.
			var lacking, undecided []string
			for _, f := range a.Indeterminate {
				lacking = append(lacking, string(f.ControlID))
				if f.ControlID == public || f.ControlID == encrypt {
					undecided = append(undecided, string(f.ControlID)+" "+id(string(f.AssetID)))
				}
			}
			slices.Sort(got)
			slices.Sort(chains)
			slices.Sort(lacking)
			if !slices.Equal(undecided, c.undecided) {
				t.Errorf("undecided %v, want %v", undecided, c.undecided)
			}
			// Changes with the next Stave version: this one reports the chain
			// without knowing if the engine is end of life. The next one requires
			// CTL.RDS.ENGINE.EOL.001 and reports none, so wantChains goes.
			var wantChains []string
			if slices.Contains(c.want, public+" "+lab) {
				wantChains = []string{"eol_database_phi_exposure " + lab}
			}
			if !slices.Equal(got, c.want) || !slices.Equal(chains, wantChains) {
				t.Errorf("findings %v, want %v; chains %v, want %v", got, c.want, chains, wantChains)
			}
			lacking = slices.Compact(lacking)
			t.Logf("%d other controls are undecided: %s", len(lacking), strings.Join(lacking, " "))
		})
	}
}

func TestInputErrors(t *testing.T) {
	for _, c := range []struct{ name, fixture, code string }{
		{"Neptune", strings.Replace(member, "aurora-mysql", "neptune", 1), "E_ENGINE_UNKNOWN"},
		{"no public setting", member + `UPDATE rds_db_instance SET publicly_accessible = NULL WHERE arn LIKE '%p-aur-1';`, "E_PUBLICLY_ACCESSIBLE_UNKNOWN"},
		{"no encryption setting", member + `UPDATE rds_db_instance SET storage_encrypted = NULL WHERE arn LIKE '%p-aur-1';`, "E_STORAGE_ENCRYPTED_UNKNOWN"},
	} {
		t.Run(c.name, func(t *testing.T) {
			snap, err := rds.Transform(t.Context(), newDB(t, good+c.fixture), rds.Options{})
			if snap != nil || transform.ExitCode(err) != transform.ExitInputError {
				t.Fatalf("want an input error, got %v", err)
			}
			if msg := err.Error(); !strings.Contains(msg, aurora) || !strings.Contains(msg, c.code) || strings.Contains(msg, fine) {
				t.Errorf("want only %s with %s: %s", aurora, c.code, msg)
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
	return compile(t, rds.PipelineSchema, "#/$defs/"+name)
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

// validateAssets checks the output holds exactly the wanted databases, each
// valid against Stave's own aws_rds_instance schema.
func validateAssets(t *testing.T, obs []byte, want []string) {
	t.Helper()
	dir, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/sufield/stave").Output()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "internal/schemas/observation/v1/asset-types/aws_rds_instance.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := compile(t, raw, "")
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(obs))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range doc.(map[string]any)["assets"].([]any) {
		m := a.(map[string]any)
		got = append(got, m["id"].(string))
		if err := s.Validate(m["properties"]); err != nil {
			t.Errorf("Stave's aws_rds_instance schema: %v", err)
		}
	}
	var wantARNs []string
	for _, i := range want {
		wantARNs = append(wantARNs, arn(i))
	}
	if !slices.Equal(got, wantARNs) {
		t.Errorf("assets %v, want %v", got, wantARNs)
	}
}

// Package stavetest checks what Stave concludes from ec2's output.
package stavetest

import (
	"bytes"
	"database/sql"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform"
	"github.com/sufield/transform/ec2"
	_ "modernc.org/sqlite"
)

const (
	imds   = "CTL.EC2.IMDSV2.001"
	public = "CTL.EC2.PUBLIC.001"
	// EBS is not collected, so Stave reports this on every instance.
	incomplete = "CTL.EC2.INCOMPLETE.001"
	chain      = "ec2_public_credential_exposure"

	insert = `INSERT INTO ec2_instance (instance_id, arn, account_id, region, state, public_ip, network_interfaces, metadata_options, instance_profile_arn) VALUES `

	required = `{"HttpEndpoint":"enabled","HttpTokens":"required"}`
	optional = `{"HttpEndpoint":"enabled","HttpTokens":"optional"}`
	off      = `{"HttpEndpoint":"disabled","HttpTokens":"optional"}`

	private = `[{"NetworkInterfaceId":"eni-1","PrivateIpAddresses":[{"PrivateIpAddress":"10.0.0.1"}]}]`
	second  = `[{"NetworkInterfaceId":"eni-1"},{"NetworkInterfaceId":"eni-2","Association":{"PublicIp":"198.51.100.2"}}]`
	// an Elastic IP on an interface's secondary private address
	secondary = `[{"NetworkInterfaceId":"eni-1","PrivateIpAddresses":[{"PrivateIpAddress":"10.0.0.1"},{"PrivateIpAddress":"10.0.0.2","Association":{"PublicIp":"198.51.100.3"}}]}]`
)

func arn(id string) string { return "arn:aws:ec2:us-east-1:111122223333:instance/" + id }

// row is one instance as SQL values; ip and metadata are SQL literals.
func row(id, state, ip, interfaces, metadata string) string {
	return insert + `('` + id + `', '` + arn(id) + `', '111122223333', 'us-east-1', ` + state + `, ` + ip + `, '` + interfaces + `', ` + metadata +
		`, 'arn:aws:iam::111122223333:instance-profile/web');`
}

func q(s string) string { return "'" + s + "'" }

func newDB(t *testing.T, fixture string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	ddl := "CREATE TABLE ec2_instance (" + strings.Join(ec2.Tables["ec2_instance"], " TEXT, ") + " TEXT);" + ec2.MetaDDL("main")
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-26T00:00:00Z', '111122223333', 'test', ?)`, ec2.SchemaVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(fixture); err != nil {
		t.Fatal(err)
	}
	return db
}

const pub = `'203.0.113.1'`

func TestFindings(t *testing.T) {
	for _, c := range []struct {
		name, fixture string
		assets        []string // instances in the output
		want          []string // "control-or-chain instance", sorted
	}{
		{"public, tokens optional", row("i-1", q("running"), pub, private, q(optional)), []string{"i-1"}, []string{imds + " i-1", public + " i-1", chain + " i-1"}},
		{"public, tokens required", row("i-1", q("running"), pub, private, q(required)), []string{"i-1"}, []string{public + " i-1"}},
		{"private, tokens optional", row("i-1", q("running"), "NULL", private, q(optional)), []string{"i-1"}, []string{imds + " i-1"}},
		{"private, tokens required", row("i-1", q("running"), "NULL", private, q(required)), []string{"i-1"}, nil},
		{"public IP only on a second interface", row("i-1", q("running"), "NULL", second, q(required)), []string{"i-1"}, []string{public + " i-1"}},
		{"public IP only on a secondary address", row("i-1", q("running"), "NULL", secondary, q(required)), []string{"i-1"}, []string{public + " i-1"}},
		{"terminated and shutting-down", row("i-1", q("terminated"), pub, "[]", "NULL") + row("i-2", q("shutting-down"), pub, private, q(optional)) + row("i-3", q("running"), "NULL", private, q(required)), []string{"i-3"}, nil},
		{"stopped, tokens optional", row("i-1", q("stopped"), "NULL", private, q(optional)), []string{"i-1"}, []string{imds + " i-1"}},
		{"public, endpoint disabled, tokens optional", row("i-1", q("running"), pub, private, q(off)), []string{"i-1"}, []string{public + " i-1"}},
		{"private, endpoint disabled, tokens optional", row("i-1", q("running"), "NULL", private, q(off)), []string{"i-1"}, nil},
		{"one good and one bad", row("i-1", q("running"), "NULL", private, q(required)) + row("i-2", q("running"), pub, private, q(optional)), []string{"i-1", "i-2"}, []string{imds + " i-2", public + " i-2", chain + " i-2"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := t.Context()
			db := newDB(t, c.fixture)
			captured, err := ec2.Captured(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "CapturedEC2"), captured)
			snap, err := ec2.Transform(ctx, db, ec2.Options{CollectedBy: "arn:aws:iam::111122223333:user/reader"})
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
			if err := ec2.CheckOutput(ctx, db, obs); err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "Ec2Snapshot"), obs)
			validateAssets(t, obs, c.assets)
			t.Logf("%s", obs)

			a, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), EvalTime: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatal(err)
			}
			id := func(assetID string) string { return assetID[strings.LastIndex(assetID, "/")+1:] }
			var got, other []string
			for _, f := range a.Findings {
				if f.ControlID == imds || f.ControlID == public {
					got = append(got, string(f.ControlID)+" "+id(string(f.AssetID)))
				} else {
					other = append(other, string(f.ControlID)+" "+id(string(f.AssetID)))
				}
			}
			for _, f := range a.ChainFindings {
				got = append(got, string(f.ChainID)+" "+id(string(f.AssetID)))
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("findings %v, want %v", got, c.want)
			}
			var wantOther []string
			for _, i := range c.assets {
				wantOther = append(wantOther, incomplete+" "+i)
			}
			slices.Sort(other)
			if !slices.Equal(other, wantOther) {
				t.Errorf("other findings %v, want %v", other, wantOther)
			}
			for _, f := range a.Indeterminate {
				if f.ControlID == imds || f.ControlID == public {
					t.Errorf("Stave could not decide %s on %s", f.ControlID, f.AssetID)
				}
			}
		})
	}
}

func TestInputErrors(t *testing.T) {
	for _, c := range []struct{ name, fixture, code string }{
		{"missing metadata options", row("i-bad", q("running"), pub, private, "NULL"), "E_HTTP_TOKENS_UNKNOWN"},
		{"unknown token value", row("i-bad", q("running"), pub, private, q(`{"HttpEndpoint":"enabled","HttpTokens":"maybe"}`)), "E_HTTP_TOKENS_UNKNOWN"},
		{"endpoint disabled, unknown token value", row("i-bad", q("running"), pub, private, q(`{"HttpEndpoint":"disabled","HttpTokens":"maybe"}`)), "E_HTTP_TOKENS_UNKNOWN"},
		{"unknown endpoint", row("i-bad", q("running"), pub, private, q(`{"HttpEndpoint":"maybe","HttpTokens":"required"}`)), "E_HTTP_ENDPOINT_UNKNOWN"},
		{"missing endpoint", row("i-bad", q("running"), pub, private, q(`{"HttpTokens":"required"}`)), "E_HTTP_ENDPOINT_UNKNOWN"},
		{"unknown state", row("i-bad", q("sleeping"), pub, private, q(required)), "E_STATE_UNKNOWN"},
		{"missing state", row("i-bad", "NULL", pub, private, q(required)), "E_STATE_UNKNOWN"},
	} {
		t.Run(c.name, func(t *testing.T) {
			snap, err := ec2.Transform(t.Context(), newDB(t, row("i-good", q("running"), "NULL", private, q(required))+c.fixture), ec2.Options{})
			if snap != nil || transform.ExitCode(err) != transform.ExitInputError {
				t.Fatalf("want an input error, got %v", err)
			}
			if msg := err.Error(); !strings.Contains(msg, "i-bad") || !strings.Contains(msg, c.code) || strings.Contains(msg, "i-good") {
				t.Errorf("want only i-bad with %s: %s", c.code, msg)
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
	return compile(t, ec2.PipelineSchema, "#/$defs/"+name)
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

// validateAssets checks the output holds exactly the wanted instances, each
// valid against Stave's own aws_ec2_instance schema.
func validateAssets(t *testing.T, obs []byte, want []string) {
	t.Helper()
	dir, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/sufield/stave").Output()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "internal/schemas/observation/v1/asset-types/aws_ec2_instance.schema.json"))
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
			t.Errorf("Stave's aws_ec2_instance schema: %v", err)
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

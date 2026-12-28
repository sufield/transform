// Package stavetest checks what Stave concludes from s3's output.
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
	"github.com/sufield/transform/s3"
	_ "modernc.org/sqlite"
)

const (
	public = "CTL.S3.PUBLIC.001"
	list   = "CTL.S3.PUBLIC.LIST.001"

	// What Steampipe returned for AWSGoat's bucket "dev" on the emulator,
	// and for a bucket created without any setting.
	dev      = "dev-blog-awsgoat-bucket-000000000000"
	fine     = "fresh-default"
	owner    = `{"Grantee":{"Type":"CanonicalUser","DisplayName":null,"EmailAddress":null,"ID":"f7b11509f4d675c3c44f0dd37ca830bb02e8cfa58f04c46283c4bfcbdce1ff45","URI":null},"Permission":"FULL_CONTROL"}`
	everyone = `{"Grantee":{"Type":"Group","DisplayName":null,"EmailAddress":null,"ID":null,"URI":"http://acs.amazonaws.com/groups/global/AllUsers"},"Permission":"READ"}`
	ownACL   = `{"Grants":[` + owner + `],"Owner":{"DisplayName":null,"ID":"f7b11509f4d675c3c44f0dd37ca830bb02e8cfa58f04c46283c4bfcbdce1ff45"}}`
	openACL  = `{"Grants":[` + owner + `,` + everyone + `],"Owner":{"DisplayName":null,"ID":"f7b11509f4d675c3c44f0dd37ca830bb02e8cfa58f04c46283c4bfcbdce1ff45"}}`
	policy   = `{"Statement":[{"Action":["s3:ListBucket","s3:GetObject"],"Effect":"Allow","Principal":{"AWS":"*"},"Resource":["arn:aws:s3:::dev-blog-awsgoat-bucket-000000000000/*","arn:aws:s3:::dev-blog-awsgoat-bucket-000000000000"]}],"Version":"2012-10-17"}`

	preferred = `{"Rules":[{"ObjectOwnership":"BucketOwnerPreferred"}]}`
	enforced  = `{"Rules":[{"ObjectOwnership":"BucketOwnerEnforced"}]}`

	off = "0, 0, 0, 0"
	on  = "1, 1, 1, 1"
)

func arn(name string) string { return "arn:aws:s3:::" + name }

func q(s string) string { return "'" + s + "'" }

// row is one bucket; settings and policy are SQL.
func row(name, settings, ownership, acl, policy string) string {
	return `INSERT INTO s3_bucket (name, arn, account_id, region, block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets, object_ownership_controls, acl, policy) VALUES (` +
		q(name) + `, ` + q(arn(name)) + `, '000000000000', 'us-east-1', ` + settings + `, ` + q(ownership) + `, ` + q(acl) + `, ` + policy + `);`
}

func account(settings string) string {
	return `INSERT INTO s3_account_settings (account_id, block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets) VALUES ('000000000000', ` + settings + `);`
}

func newDB(t *testing.T, fixture string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	ddl := "CREATE TABLE s3_bucket (" + strings.Join(s3.Tables["s3_bucket"], ", ") + ");" +
		"CREATE TABLE s3_account_settings (" + strings.Join(s3.Tables["s3_account_settings"], ", ") + ");" + s3.MetaDDL("main")
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-26T00:00:00Z', '000000000000', 'test', ?)`, s3.SchemaVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(fixture); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestFindings(t *testing.T) {
	good := row(fine, on, enforced, ownACL, "NULL")
	for _, c := range []struct {
		name, fixture string
		assets        []string // buckets in the output
		want          []string // "control-or-chain bucket", sorted
		undecided     []string // the same, for what Stave could not decide
	}{
		{"the lab, beside a bucket that is fine", row(dev, off, preferred, openACL, q(policy)) + good, []string{dev, fine}, []string{public + " " + dev, list + " " + dev}, nil},
		{"the lab after put-public-access-block, policy still there", row(dev, on, preferred, ownACL, q(policy)) + good, []string{dev, fine}, nil, nil},
		{"the lab closed by the account", row(dev, off, preferred, openACL, q(policy)) + account(on), []string{dev}, nil, nil},
		{"the account's settings are off", row(dev, off, preferred, openACL, q(policy)) + account(off), []string{dev}, []string{public + " " + dev, list + " " + dev}, nil},
		{"only the ACL is public", row(dev, off, preferred, openACL, "NULL"), []string{dev}, []string{list + " " + dev}, []string{public + " " + dev}},
		{"the two Block settings close nothing", row(dev, "1, 1, 0, 0", preferred, openACL, q(policy)), []string{dev}, []string{public + " " + dev, list + " " + dev}, nil},
		{"an object ACL could be public", row(dev, off, preferred, ownACL, "NULL"), []string{dev}, nil, []string{public + " " + dev}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := t.Context()
			db := newDB(t, c.fixture)
			captured, err := s3.Captured(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "CapturedS3"), captured)
			snap, err := s3.Transform(ctx, db, s3.Options{CollectedBy: "arn:aws:iam::000000000000:user/reader"})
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
			if err := s3.CheckOutput(ctx, db, obs); err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "S3Snapshot"), obs)
			validateAssets(t, obs, c.assets)
			t.Logf("%s", obs)

			a, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), EvalTime: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatal(err)
			}
			id := func(assetID string) string { return strings.TrimPrefix(assetID, "arn:aws:s3:::") }
			var got, other []string
			for _, f := range a.Findings {
				if f.ControlID == public || f.ControlID == list {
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
			if len(other) > 0 {
				t.Errorf("other findings %v", other)
			}
			// Stave keeps these apart from the findings and from the passes.
			var undecided []string
			for _, f := range a.Indeterminate {
				if f.ControlID == public || f.ControlID == list {
					undecided = append(undecided, string(f.ControlID)+" "+id(string(f.AssetID)))
				}
			}
			slices.Sort(undecided)
			if !slices.Equal(undecided, c.undecided) {
				t.Errorf("undecided %v, want %v", undecided, c.undecided)
			}
		})
	}
}

func TestInputErrors(t *testing.T) {
	for _, c := range []struct{ name, fixture, code string }{
		{"a setting is missing", row("b-bad", "1, 1, 1, NULL", preferred, ownACL, "NULL"), "E_PUBLIC_ACCESS_BLOCK_UNKNOWN"},
		{"unknown grantee", row("b-bad", off, preferred, `{"Grants":[{"Grantee":{"Type":"Robot"},"Permission":"READ"}]}`, "NULL"), "E_ACL_UNKNOWN"},
		{"unknown ownership", row("b-bad", off, `{"Rules":[{"ObjectOwnership":"Someone"}]}`, ownACL, "NULL"), "E_OBJECT_OWNERSHIP_UNKNOWN"},
		{"misspelled policy", row("b-bad", off, preferred, ownACL, q(`{"Statment":[]}`)), "E_POLICY_DOCUMENT_INVALID"},
	} {
		t.Run(c.name, func(t *testing.T) {
			snap, err := s3.Transform(t.Context(), newDB(t, row("b-good", on, enforced, ownACL, "NULL")+c.fixture), s3.Options{})
			if snap != nil || transform.ExitCode(err) != transform.ExitInputError {
				t.Fatalf("want an input error, got %v", err)
			}
			if msg := err.Error(); !strings.Contains(msg, "b-bad") || !strings.Contains(msg, c.code) || strings.Contains(msg, "b-good") {
				t.Errorf("want only b-bad with %s: %s", c.code, msg)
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
	return compile(t, s3.PipelineSchema, "#/$defs/"+name)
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

// validateAssets checks the output holds exactly the wanted buckets, each
// valid against Stave's own aws_s3_bucket schema.
func validateAssets(t *testing.T, obs []byte, want []string) {
	t.Helper()
	dir, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/sufield/stave").Output()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "internal/schemas/observation/v1/asset-types/aws_s3_bucket.schema.json"))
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
			t.Errorf("Stave's aws_s3_bucket schema: %v", err)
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

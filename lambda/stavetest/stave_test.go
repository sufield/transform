// Package stavetest checks what Stave concludes from lambda's output.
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
	"github.com/sufield/transform/lambda"
	_ "modernc.org/sqlite"
)

const (
	control = "CTL.LAMBDA.URL.AUTH.001"

	// What Steampipe returned for CloudFoxable's function "furls1" on the
	// emulator, before and after update-function-url-config --auth-type AWS_IAM,
	// and for functions without a URL, with one only on the alias "prod", and
	// with only the first of the two permissions.
	lab       = "furls1"
	fine      = "nourl"
	aliased   = "aliased"
	onlyFirst = "onlyfirst"

	before      = `{"AuthType":"NONE","CreationTime":"2026-12-28T12:35:23.446976590Z","FunctionArn":"arn:aws:lambda:us-west-2:000000000000:function:furls1","FunctionUrl":"https://127.0.0.1:45957/_aws/lambda-url/56ab68cd68f245818a5d074b3e87557c/","LastModifiedTime":"2026-12-28T12:35:23.446976590Z","Cors":null,"InvokeMode":"BUFFERED","ResultMetadata":{}}`
	after       = `{"AuthType":"AWS_IAM","CreationTime":"2026-12-28T12:35:23.446976590Z","FunctionArn":"arn:aws:lambda:us-west-2:000000000000:function:furls1","FunctionUrl":"https://127.0.0.1:45957/_aws/lambda-url/56ab68cd68f245818a5d074b3e87557c/","LastModifiedTime":"2026-12-28T12:35:58.166704967Z","Cors":null,"InvokeMode":"BUFFERED","ResultMetadata":{}}`
	labPolicy   = `{"Id":"default","Statement":[{"Action":"lambda:InvokeFunctionUrl","Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}},"Effect":"Allow","Principal":"*","Resource":"arn:aws:lambda:us-west-2:000000000000:function:furls1","Sid":"FunctionURLAllowPublicAccess"},{"Action":"lambda:InvokeFunction","Condition":{"Bool":{"lambda:InvokedViaFunctionUrl":"true"}},"Effect":"Allow","Principal":"*","Resource":"arn:aws:lambda:us-west-2:000000000000:function:furls1","Sid":"FunctionURLAllowInvokeAction"}],"Version":"2012-10-17"}`
	firstURL    = `{"AuthType":"NONE","CreationTime":"2026-12-28T12:35:56.228190591Z","FunctionArn":"arn:aws:lambda:us-west-2:000000000000:function:onlyfirst","FunctionUrl":"https://127.0.0.1:34899/_aws/lambda-url/a732827d4ef544a79039e3c9df3aeba0/","LastModifiedTime":"2026-12-28T12:35:56.228190591Z","Cors":null,"InvokeMode":"BUFFERED","ResultMetadata":{}}`
	firstPolicy = `{"Id":"default","Statement":[{"Action":"lambda:InvokeFunctionUrl","Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}},"Effect":"Allow","Principal":"*","Resource":"arn:aws:lambda:us-west-2:000000000000:function:onlyfirst","Sid":"a"}],"Version":"2012-10-17"}`
	aliasURL    = `{"AuthType":"NONE","CreationTime":"2026-12-28T12:35:56.798311924Z","FunctionArn":"arn:aws:lambda:us-west-2:000000000000:function:aliased:prod","FunctionUrl":"https://127.0.0.1:41345/_aws/lambda-url/3fe3531248414122a4eaa7894edf1ce3/","LastModifiedTime":"2026-12-28T12:35:56.798311924Z","Cors":null,"InvokeMode":"BUFFERED","ResultMetadata":{}}`
	aliasPolicy = `{"Version":"2012-10-17","Id":"default","Statement":[{"Sid":"a","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":"arn:aws:lambda:us-west-2:000000000000:function:aliased:prod","Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}}]}`
)

func arn(name string) string { return "arn:aws:lambda:us-west-2:000000000000:function:" + name }

// q is s as SQL, with "" as NULL.
func q(s string) string {
	if s == "" {
		return "NULL"
	}
	return "'" + s + "'"
}

func row(name, url, policy string) string {
	return `INSERT INTO lambda_function (name, arn, account_id, region, url_config, policy) VALUES (` +
		q(name) + `, ` + q(arn(name)) + `, '000000000000', 'us-west-2', ` + q(url) + `, ` + q(policy) + `);`
}

func alias(function, name, url, policy string) string {
	return `INSERT INTO lambda_alias (name, function_name, alias_arn, account_id, region, url_config, policy) VALUES (` +
		q(name) + `, ` + q(function) + `, ` + q(arn(function)+":"+name) + `, '000000000000', 'us-west-2', ` + q(url) + `, ` + q(policy) + `);`
}

func newDB(t *testing.T, fixture string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	ddl := "CREATE TABLE lambda_function (" + strings.Join(lambda.Tables["lambda_function"], ", ") + ");" +
		"CREATE TABLE lambda_alias (" + strings.Join(lambda.Tables["lambda_alias"], ", ") + ");" + lambda.MetaDDL("main")
	if _, err := db.Exec(ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-28T00:00:00Z', '000000000000', 'test', ?)`, lambda.SchemaVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(fixture); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestFindings(t *testing.T) {
	good := row(fine, "", "")
	for _, c := range []struct {
		name, fixture string
		assets        []string                 // functions in the output
		want          []string                 // functions with a finding of control
		access        map[string]lambda.Access // what URLs says of each function's only URL
	}{
		{"the lab, beside a function without a URL", row(lab, before, labPolicy) + good, []string{lab, fine}, []string{lab}, map[string]lambda.Access{lab: lambda.Open}},
		{"the lab after the fix, policy still there", row(lab, after, labPolicy) + good, []string{lab, fine}, nil, map[string]lambda.Access{lab: lambda.Open}},
		{"only one permission", row(onlyFirst, firstURL, firstPolicy), []string{onlyFirst}, []string{onlyFirst}, map[string]lambda.Access{onlyFirst: lambda.NotCertain}},
		{"no permission", row(lab, before, ""), []string{lab}, []string{lab}, map[string]lambda.Access{lab: lambda.NotOpen}},
		{"the URL is on an alias", row(aliased, "", "") + alias(aliased, "prod", aliasURL, aliasPolicy), []string{aliased}, []string{aliased}, map[string]lambda.Access{aliased: lambda.NotCertain}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db := newDB(t, c.fixture)
			captured, err := lambda.Captured(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "CapturedLambda"), captured)
			snap, err := lambda.Transform(ctx, db, lambda.Options{CollectedBy: "arn:aws:iam::000000000000:user/reader"})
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
			if err := lambda.CheckOutput(ctx, db, obs); err != nil {
				t.Fatal(err)
			}
			validate(t, contractSchema(t, "LambdaSnapshot"), obs)
			validateAssets(t, obs, c.assets)
			t.Logf("%s", obs)
			for name, want := range c.access {
				if urls := snap.URLs(arn(name)); len(urls) != 1 || urls[0].Access != want {
					t.Errorf("%s: URLs %v, want %s", name, urls, want)
				}
			}

			a, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), EvalTime: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatal(err)
			}
			id := func(assetID string) string { return strings.TrimPrefix(assetID, arn("")) }
			var got, chains, incomplete, undecided []string
			for _, f := range a.Findings {
				switch f.ControlID {
				case control:
					got = append(got, id(string(f.AssetID)))
				case "CTL.LAMBDA.INCOMPLETE.001": // on every function: we don't write what the other controls read
					incomplete = append(incomplete, id(string(f.AssetID)))
				default:
					t.Errorf("other finding %s %s", f.ControlID, id(string(f.AssetID)))
				}
			}
			for _, f := range a.ChainFindings {
				if f.ChainID != "lambda_public_exposure" {
					t.Errorf("other chain %s", f.ChainID)
				}
				chains = append(chains, id(string(f.AssetID)))
			}
			// Stave keeps these apart from the findings and from the passes.
			var lacking []string
			for _, f := range a.Indeterminate {
				lacking = append(lacking, string(f.ControlID))
				if f.ControlID == control {
					undecided = append(undecided, id(string(f.AssetID)))
				}
			}
			slices.Sort(got)
			slices.Sort(chains)
			slices.Sort(incomplete)
			slices.Sort(lacking)
			if !slices.Equal(got, c.want) || !slices.Equal(chains, c.want) || !slices.Equal(incomplete, c.assets) || undecided != nil {
				t.Errorf("findings %v, chains %v, want %v; incomplete %v, want %v; undecided %v, want none", got, chains, c.want, incomplete, c.assets, undecided)
			}
			lacking = slices.Compact(lacking)
			t.Logf("%d other controls are undecided: %s", len(lacking), strings.Join(lacking, " "))
		})
	}
}

func TestInputErrors(t *testing.T) {
	for _, c := range []struct{ name, fixture, code string }{
		{"unknown AuthType", row("f-bad", `{"AuthType":"COGNITO"}`, ""), "E_URL_AUTH_TYPE_UNKNOWN"},
		{"URL setting without AuthType", row("f-bad", `{}`, ""), "E_URL_AUTH_TYPE_UNKNOWN"},
		{"alias without its function", alias("f-bad", "prod", aliasURL, ""), "E_ALIAS_ID"},
		{"misspelled policy", row("f-bad", before, `{"Statment":[]}`), "E_POLICY_DOCUMENT_INVALID"},
	} {
		t.Run(c.name, func(t *testing.T) {
			snap, err := lambda.Transform(t.Context(), newDB(t, row("f-good", after, labPolicy)+c.fixture), lambda.Options{})
			if snap != nil || transform.ExitCode(err) != transform.ExitInputError {
				t.Fatalf("want an input error, got %v", err)
			}
			if msg := err.Error(); !strings.Contains(msg, "f-bad") || !strings.Contains(msg, c.code) || strings.Contains(msg, "f-good") {
				t.Errorf("want only f-bad with %s: %s", c.code, msg)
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
	return compile(t, lambda.PipelineSchema, "#/$defs/"+name)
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

// validateAssets checks the output holds exactly the wanted functions, each
// valid against Stave's own aws_lambda_function schema.
func validateAssets(t *testing.T, obs []byte, want []string) {
	t.Helper()
	dir, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/sufield/stave").Output()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "internal/schemas/observation/v1/asset-types/aws_lambda_function.schema.json"))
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
			t.Errorf("Stave's aws_lambda_function schema: %v", err)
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

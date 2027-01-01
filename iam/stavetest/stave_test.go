// Package stavetest checks what Stave concludes from iam's output.
package stavetest

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform/iam"
	_ "modernc.org/sqlite"
)

const (
	admin = "CTL.IAM.POLICY.ADMIN.001"
	who   = "arn:aws:iam::000000000000:user/u"
)

// What Stave says of a user whose has_admin_access is true, false or left out.
func TestAdminControl(t *testing.T) {
	for _, c := range []struct{ name, statements, want string }{
		{"true: *", `{"Effect":"Allow","Action":"*","Resource":"*"}`, "finding"},
		{"true: * but without MFA", `{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}`, "finding"},
		{"false: all but IAM", `{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`, "pass"},
		{"left out: all but some of IAM", `{"Effect":"Allow","NotAction":["iam:Update*","iam:Create*","iam:Attach*"],"Resource":"*"}`, "undecided"},
		{"left out: * only with MFA", `{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`, "undecided"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := t.Context()
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1)
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := db.ExecContext(ctx, q, args...); err != nil {
					t.Fatal(err)
				}
			}
			for table, cols := range iam.Tables {
				if table != "_snapshot_meta" {
					exec("CREATE TABLE " + table + " (" + strings.Join(cols, ", ") + ")")
				}
			}
			exec(iam.MetaDDL("main"))
			exec(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-26T00:00:00Z', '000000000000', 'test', ?)`, iam.SchemaVersion)
			exec(`INSERT INTO iam_user (arn, name, groups, inline_policies) VALUES (?, 'u', '[]', json_array(json_object('PolicyName', 'p', 'PolicyDocument', json(?))))`,
				who, `{"Version":"2012-10-17","Statement":[`+c.statements+`]}`)
			snap, err := iam.Transform(ctx, db, iam.Options{})
			if err != nil {
				t.Fatal(err)
			}
			r, err := snap.Reader()
			if err != nil {
				t.Fatal(err)
			}
			a, err := stave.Apply(ctx, stave.Config{Snapshot: r, EvalTime: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatal(err)
			}
			got := "pass"
			for _, f := range a.Indeterminate { // Stave keeps these apart from the findings and the passes
				if f.ControlID == admin && f.AssetID == who {
					got = "undecided"
				}
			}
			for _, f := range a.Findings {
				if f.ControlID == admin && f.AssetID == who {
					got = "finding"
				}
			}
			if got != c.want {
				t.Errorf("%s: %s, want %s", admin, got, c.want)
			}
		})
	}
}

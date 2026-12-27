package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sufield/transform"
)

// sourceTypeOf runs the transform and returns generated_by.source_type.
func sourceTypeOf(t *testing.T, db *sql.DB) string {
	t.Helper()
	var obs struct {
		GeneratedBy struct {
			SourceType string `json:"source_type"`
		} `json:"generated_by"`
	}
	if err := json.Unmarshal(readAll(t, run(t, db)), &obs); err != nil {
		t.Fatal(err)
	}
	return obs.GeneratedBy.SourceType
}

// oldMeta replaces the metadata with the table databases had before source
// and complete existed.
func oldMeta(t *testing.T, db *sql.DB) {
	t.Helper()
	exec(t, db, `DROP TABLE _snapshot_meta`)
	exec(t, db, `CREATE TABLE _snapshot_meta (captured_at TEXT, account_id TEXT, plugin_version TEXT, schema_version INTEGER)`)
	exec(t, db, `INSERT INTO _snapshot_meta VALUES ('2026-12-23T00:00:00Z', '000000000000', 'v1', ?)`, SchemaVersion)
}

func TestSourceType(t *testing.T) {
	for name, c := range map[string]struct{ set, want string }{
		"not stated": {``, "steampipe.sqlite"},
		"steampipe":  {`source = 'steampipe', complete = 0`, "steampipe.sqlite"},
		"gaad":       {`source = 'gaad', complete = 1`, "gaad.sqlite"},
	} {
		db := newDB(t)
		user(t, db, "u")
		if c.set != "" {
			exec(t, db, `UPDATE _snapshot_meta SET `+c.set)
		}
		if got := sourceTypeOf(t, db); got != c.want {
			t.Errorf("%s: source_type %q, want %q", name, got, c.want)
		}
	}
	db := newDB(t)
	user(t, db, "u")
	oldMeta(t, db)
	if got := sourceTypeOf(t, db); got != "steampipe.sqlite" {
		t.Errorf("old database: source_type %q", got)
	}
}

// An unknown source is never guessed, and a gaad capture that did not mark
// itself complete is refused.
func TestBadSourceIsInputError(t *testing.T) {
	for set, code := range map[string]string{
		`source = 'config'`:               codeSourceUnknown,
		`source = ''`:                     codeSourceUnknown,
		`source = 'GAAD', complete = 1`:   codeSourceUnknown,
		`source = 'gaad'`:                 codeCaptureIncomplete,
		`source = 'gaad', complete = 0`:   codeCaptureIncomplete,
		`source = 'gaad', complete = 'x'`: codeCaptureIncomplete,
	} {
		db := newDB(t)
		user(t, db, "u")
		exec(t, db, `UPDATE _snapshot_meta SET `+set)
		_, err := Transform(context.Background(), db, Options{})
		var ce *transform.ContractError
		if !errors.As(err, &ce) || ce.Side != "input" || ce.Violations[0].Code != code {
			t.Errorf("%s: want input error %s, got %v", set, code, err)
		}
	}
}

// 100 entries may be a cut list, except from gaad, which reads every page.
func TestLongListsAllowedOnlyFromGAAD(t *testing.T) {
	inline := make([]string, 100)
	for i := range inline {
		inline[i] = fmt.Sprintf(`{"PolicyName":"p%d","PolicyDocument":{"Statement":[]}}`, i)
	}
	for set, ok := range map[string]bool{
		`source = 'gaad', complete = 1`:      true,
		`source = 'steampipe', complete = 0`: false,
		`source = NULL`:                      false,
	} {
		db := newDB(t)
		exec(t, db, `INSERT INTO iam_user (arn, name, inline_policies) VALUES (?, 'u', ?)`, acct+"user/u", "["+strings.Join(inline, ",")+"]")
		exec(t, db, `UPDATE _snapshot_meta SET `+set)
		_, err := Transform(context.Background(), db, Options{})
		if ok != (err == nil) || (!ok && !strings.Contains(err.Error(), codeListMayBeCut)) {
			t.Errorf("%s: %v", set, err)
		}
	}
}

// CapturedIAM carries source and complete when the database has them, so
// the contract sees them, and leaves them out of old databases.
func TestCapturedCarriesSource(t *testing.T) {
	db := newDB(t)
	exec(t, db, `UPDATE _snapshot_meta SET source = 'gaad', complete = 1`)
	b, err := Captured(context.Background(), db)
	if err != nil || !strings.Contains(string(b), `"complete":1`) || !strings.Contains(string(b), `"source":"gaad"`) {
		t.Errorf("%v: %s", err, b)
	}
	oldMeta(t, db)
	if b, err = Captured(context.Background(), db); err != nil || strings.Contains(string(b), `"source"`) {
		t.Errorf("old database: %v: %s", err, b)
	}
}

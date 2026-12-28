// Package lambda turns a Lambda snapshot in SQLite into an obs.v0.1
// observation: for each function, whether it has a function URL and whether
// that URL takes requests without a signature. transform.sql reads the rows
// and policy.go the resource-based policies. No network, no Steampipe, no Stave.
package lambda

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// SchemaVersion is the snapshot layout this package reads. Bump it when a
// table or column below changes.
const SchemaVersion = 1

// Tables is the snapshot layout: table name to the columns transform reads.
// url_config and policy are JSON as Lambda returns them. NULL means that there
// is none, never "not read": capture must fail on a refused call. An alias has
// a URL and a policy of its own, which the function's row doesn't show.
// Capture and transform meet only here.
var Tables = map[string][]string{
	"lambda_function": {"name", "arn", "account_id", "region", "url_config", "policy"},
	"lambda_alias":    {"name", "function_name", "alias_arn", "account_id", "region", "url_config", "policy"},
	"_snapshot_meta":  {"captured_at", "account_id", "plugin_version", "schema_version"},
}

// MetaDDL creates the _snapshot_meta table in the given schema ("main" or an
// attached database name).
func MetaDDL(schema string) string {
	return "CREATE TABLE " + schema + "._snapshot_meta (captured_at TEXT, account_id TEXT, plugin_version TEXT, schema_version INTEGER)"
}

// Meta is the snapshot's single _snapshot_meta row.
type Meta struct {
	CapturedAt    string
	AccountID     string
	PluginVersion string
	SchemaVersion int
}

// CheckSchema verifies every table and column in Tables exists and the
// snapshot was written for SchemaVersion, and returns its metadata.
func CheckSchema(ctx context.Context, db *sql.DB) (Meta, error) {
	for table, cols := range Tables {
		rows, err := db.QueryContext(ctx, "SELECT "+strings.Join(cols, ", ")+" FROM "+table+" LIMIT 0")
		if err != nil {
			return Meta{}, fmt.Errorf("snapshot table %s: %w", table, err)
		}
		rows.Close()
	}
	var m Meta
	err := db.QueryRowContext(ctx, "SELECT captured_at, account_id, plugin_version, schema_version FROM _snapshot_meta").
		Scan(&m.CapturedAt, &m.AccountID, &m.PluginVersion, &m.SchemaVersion)
	if err != nil {
		return Meta{}, fmt.Errorf("snapshot metadata: %w", err)
	}
	if m.SchemaVersion != SchemaVersion {
		return Meta{}, fmt.Errorf("snapshot schema version %d, want %d", m.SchemaVersion, SchemaVersion)
	}
	if _, err := time.Parse(time.RFC3339, m.CapturedAt); err != nil {
		return Meta{}, fmt.Errorf("captured_at: %w", err)
	}
	return m, nil
}

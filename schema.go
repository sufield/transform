// Package transform turns an IAM snapshot in SQLite into an obs.v0.1
// observation and decides, for each principal, which escalation paths are
// open. It uses only database/sql and the standard library: no network, no
// Steampipe, no Stave, so it can be lifted out as a library unchanged.
package transform

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// SchemaVersion is the snapshot layout this package reads. Bump it when a
// table or column below changes.
const SchemaVersion = 2 // 2: iam_policy_version (privesc2)

// Tables is the snapshot layout: table name to the columns transform reads.
// Capture and transform meet only here.
var Tables = map[string][]string{
	"iam_user":   {"arn", "name", "groups", "inline_policies", "attached_policy_arns", "permissions_boundary_arn"},
	"iam_role":   {"arn", "name", "assume_role_policy", "inline_policies", "attached_policy_arns", "permissions_boundary_arn"},
	"iam_group":  {"arn", "name", "inline_policies", "attached_policy_arns"},
	"iam_policy": {"arn", "name", "policy"},
	// every version of each customer-managed policy, default included
	"iam_policy_version": {"policy_arn", "version_id", "is_default", "document"},
	"_snapshot_meta":     {"captured_at", "account_id", "plugin_version", "schema_version"},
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
		have := map[string]bool{}
		rows, err := db.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
		if err != nil {
			return Meta{}, err
		}
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				rows.Close()
				return Meta{}, err
			}
			have[c] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return Meta{}, err
		}
		var missing []string
		for _, c := range cols {
			if !have[c] {
				missing = append(missing, c)
			}
		}
		if len(have) == 0 {
			return Meta{}, fmt.Errorf("snapshot has no table %s", table)
		}
		if len(missing) > 0 {
			return Meta{}, fmt.Errorf("snapshot table %s lacks %s", table, strings.Join(missing, ", "))
		}
	}
	var m Meta
	err := db.QueryRowContext(ctx, `SELECT captured_at, account_id, plugin_version, schema_version FROM _snapshot_meta`).
		Scan(&m.CapturedAt, &m.AccountID, &m.PluginVersion, &m.SchemaVersion)
	if err != nil {
		return Meta{}, fmt.Errorf("snapshot metadata: %w", err)
	}
	if m.SchemaVersion != SchemaVersion {
		return Meta{}, fmt.Errorf("snapshot schema version %d, want %d", m.SchemaVersion, SchemaVersion)
	}
	return m, nil
}

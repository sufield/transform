// Package iam turns an IAM snapshot in SQLite into an obs.v0.1
// observation and decides, for each principal, which escalation paths are
// open. It uses only database/sql, the standard library and the shared
// transform package: no network, no Steampipe, no Stave.
package iam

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

// metaOptional are _snapshot_meta columns that databases captured before
// they existed lack: how the snapshot was made, and 1 once capture proved
// that it read everything.
var metaOptional = []string{"source", "complete"}

// Sources a snapshot may state. One that states none (no column, or null)
// is treated as SourceSteampipe.
const (
	SourceSteampipe = "steampipe" // some lists may stop at their first page
	SourceGAAD      = "gaad"      // GetAccountAuthorizationDetails, every page
)

// MetaDDL creates the _snapshot_meta table in the given schema ("main" or an
// attached database name).
func MetaDDL(schema string) string {
	return "CREATE TABLE " + schema + "._snapshot_meta (captured_at TEXT, account_id TEXT, plugin_version TEXT, schema_version INTEGER, source TEXT, complete INTEGER)"
}

// Meta is the snapshot's single _snapshot_meta row.
type Meta struct {
	CapturedAt    string
	AccountID     string
	PluginVersion string
	SchemaVersion int
	Source        string // SourceSteampipe or SourceGAAD
}

// columns returns the names of table's columns, none if it does not exist.
func columns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	have := map[string]bool{}
	err := query(ctx, db, `SELECT name FROM pragma_table_info('`+table+`')`, func(c []sql.NullString) error {
		have[c[0].String] = true
		return nil
	})
	return have, err
}

// CheckSchema verifies every table and column in Tables exists, the
// snapshot was written for SchemaVersion, its source is known and a gaad
// capture is marked complete, and returns its metadata.
func CheckSchema(ctx context.Context, db *sql.DB) (Meta, error) {
	optional := map[string]string{} // metaOptional column to the SQL that reads it
	for table, cols := range Tables {
		have, err := columns(ctx, db, table)
		if err != nil {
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
		if table == "_snapshot_meta" {
			for _, c := range metaOptional {
				optional[c] = "NULL"
				if have[c] {
					optional[c] = c
				}
			}
		}
	}
	var m Meta
	var source, complete sql.NullString
	err := db.QueryRowContext(ctx, `SELECT captured_at, account_id, plugin_version, schema_version, `+optional["source"]+`, `+optional["complete"]+` FROM _snapshot_meta`).
		Scan(&m.CapturedAt, &m.AccountID, &m.PluginVersion, &m.SchemaVersion, &source, &complete)
	if err != nil {
		return Meta{}, fmt.Errorf("snapshot metadata: %w", err)
	}
	if m.SchemaVersion != SchemaVersion {
		return Meta{}, fmt.Errorf("snapshot schema version %d, want %d", m.SchemaVersion, SchemaVersion)
	}
	m.Source = SourceSteampipe
	if source.Valid {
		m.Source = source.String
	}
	if m.Source != SourceSteampipe && m.Source != SourceGAAD {
		return Meta{}, inputError(codeSourceUnknown, "snapshot source %q is not %s or %s", m.Source, SourceSteampipe, SourceGAAD)
	}
	if m.Source == SourceGAAD && complete.String != "1" {
		return Meta{}, inputError(codeCaptureIncomplete, "%s snapshot is not marked complete: its capture did not finish", SourceGAAD)
	}
	return m, nil
}

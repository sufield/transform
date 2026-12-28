// Package vpc turns a VPC snapshot in SQLite into an obs.v0.1 observation: for
// each security group, whether it opens SSH to a private address range.
// transform.sql reads the groups, addresses.sql the VPCs and their peerings, and
// rules.go tells whose range it is. No network, no Steampipe, no Stave.
package vpc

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
// Each list in a column is JSON as EC2 returns it. A group without rules has the
// list [], never NULL, and an empty table means none: capture must fail on a
// refused call. Capture and transform meet only here.
var Tables = map[string][]string{
	"vpc_security_group": {"group_id", "arn", "account_id", "region", "vpc_id", "ip_permissions"},
	"vpc":                {"vpc_id", "title", "cidr_block_association_set"},
	"vpc_peering_connection": {"id", "status_code",
		"requester_vpc_id", "requester_owner_id", "requester_region", "requester_cidr_block_set",
		"accepter_vpc_id", "accepter_owner_id", "accepter_region", "accepter_cidr_block_set"},
	"vpc_route_table": {"route_table_id", "vpc_id", "associations", "routes"},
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

package ec2

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"io"

	"github.com/sufield/transform"
)

//go:embed transform.sql
var transformSQL string

// Options tunes Transform.
type Options struct {
	ToolVersion string // the transform build, written as generated_by.tool_version; empty omits it
	CollectedBy string // ARN of the credentials that collected the snapshot, written as generated_by.collected_by; empty omits it
}

// Snapshot is the transformed observation.
type Snapshot struct {
	CapturedAt  string
	AccountID   string
	ToolVersion string
	CollectedBy string
	assets      []transform.Asset
}

// Transform reads the snapshot and maps every instance that still exists. A
// missing or unknown value is an input ContractError naming each instance.
func Transform(ctx context.Context, db *sql.DB, opt Options) (*Snapshot, error) {
	meta, err := CheckSchema(ctx, db)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, transformSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	snap := &Snapshot{CapturedAt: meta.CapturedAt, AccountID: meta.AccountID, ToolVersion: opt.ToolVersion, CollectedBy: opt.CollectedBy, assets: []transform.Asset{}}
	var bad transform.Violations
	for rows.Next() {
		var arn, properties, code, message sql.NullString
		if err := rows.Scan(&arn, &properties, &code, &message); err != nil {
			return nil, err
		}
		if code.Valid {
			bad.Add(code.String, "%s", message.String)
			continue
		}
		a := transform.Asset{ID: arn.String, Type: "aws_ec2_instance", Vendor: "aws"}
		if err := json.Unmarshal([]byte(properties.String), &a.Properties); err != nil {
			return nil, err
		}
		snap.assets = append(snap.assets, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := bad.Err("input", inputContract); err != nil {
		return nil, err // every bad row, not only the first
	}
	return snap, nil
}

// Reader returns the snapshot as obs.v0.1 JSON, for stave.Apply.
func (s *Snapshot) Reader() (io.Reader, error) {
	return transform.Observation(s.CapturedAt, transform.GeneratedBy{
		SourceType: "steampipe.sqlite", Tool: "ec2-transform", Provider: "aws", ToolVersion: s.ToolVersion, CollectedBy: s.CollectedBy,
	}, s.assets)
}

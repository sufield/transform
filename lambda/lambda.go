package lambda

import (
	"context"
	"database/sql"
	_ "embed"
	"io"

	"github.com/sufield/transform"
	"github.com/sufield/transform/internal/policydoc"
)

//go:embed transform.sql
var transformSQL string

// Options tunes Transform.
type Options struct {
	ToolVersion string // the transform build, written as generated_by.tool_version; empty omits it
	CollectedBy string // ARN of the credentials that collected the snapshot, written as generated_by.collected_by; empty omits it
}

// URL is one function URL.
type URL struct {
	Qualifier string // the alias it belongs to; "" for the function itself
	AuthType  string // NONE or AWS_IAM

	// Access is what the resource-based policy says about callers without
	// credentials if AuthType is NONE. With AWS_IAM it says who would get in
	// if NONE came back.
	Access Access
}

// Snapshot is the transformed observation.
type Snapshot struct {
	CapturedAt  string
	AccountID   string
	ToolVersion string
	CollectedBy string

	assets []transform.Asset
	urls   map[string][]URL
}

// Transform reads the snapshot and maps every function. A missing or unknown
// value is an input ContractError naming each function or alias.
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
	snap := &Snapshot{CapturedAt: meta.CapturedAt, AccountID: meta.AccountID, ToolVersion: opt.ToolVersion, CollectedBy: opt.CollectedBy,
		assets: []transform.Asset{}, urls: map[string][]URL{}}
	var functions []string
	var function target // the one whose rows are being read
	var bad transform.Violations
	for rows.Next() {
		var functionARN, qualifier, arn, authType, policy, code, message sql.NullString
		if err := rows.Scan(&functionARN, &qualifier, &arn, &authType, &policy, &code, &message); err != nil {
			return nil, err
		}
		if code.Valid {
			bad.Add(code.String, "%s", message.String)
			continue
		}
		t := target{arn: arn.String}
		if policy.Valid {
			var faults transform.Violations
			t.policy, faults = policydoc.Parse(arn.String+" policy", policy.String, policydoc.Resource)
			bad = append(bad, faults...)
		}
		var of *target
		if qualifier.String == "" {
			function = t
			functions = append(functions, t.arn)
		} else {
			of = &function
		}
		if authType.Valid {
			snap.urls[functionARN.String] = append(snap.urls[functionARN.String], URL{qualifier.String, authType.String, access(t, of)})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := bad.Err("input", inputContract); err != nil {
		return nil, err // every bad row, not only the first
	}
	for _, arn := range functions {
		snap.assets = append(snap.assets, asset(arn, snap.urls[arn]))
	}
	return snap, nil
}

// asset is one function with all its URLs: a single one with AuthType NONE is
// enough. Without a URL there is no AuthType to write.
func asset(arn string, urls []URL) transform.Asset {
	url := map[string]any{"configured": len(urls) > 0}
	for _, u := range urls {
		url["auth_type_none"] = u.AuthType == "NONE" || url["auth_type_none"] == true
	}
	return transform.Asset{ID: arn, Type: "aws_lambda_function", Vendor: "aws",
		Properties: map[string]any{"compute": map[string]any{"kind": "function", "function_url": url}}}
}

// URLs returns every URL of a function, its own first, then those of its
// aliases by name: none if configured is false.
func (s *Snapshot) URLs(functionARN string) []URL { return s.urls[functionARN] }

// Reader returns the snapshot as obs.v0.1 JSON, for stave.Apply.
func (s *Snapshot) Reader() (io.Reader, error) {
	return transform.Observation(s.CapturedAt, transform.GeneratedBy{
		SourceType: "steampipe.sqlite", Tool: "lambda-transform", Provider: "aws", ToolVersion: s.ToolVersion, CollectedBy: s.CollectedBy,
	}, s.assets)
}

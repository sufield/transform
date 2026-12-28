package s3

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

// Grant is one way in for anyone on the internet that nothing closes.
type Grant struct {
	Field     string // public_read or public_list
	Source    string // policy or acl
	Statement string // the policy statement's Sid, else #<its position>; "" for the ACL
}

// Snapshot is the transformed observation, and what it can't tell.
type Snapshot struct {
	CapturedAt  string
	AccountID   string
	ToolVersion string
	CollectedBy string

	// AccountSettingsRead is false if the snapshot lacks the account's own
	// Public Access Block. Each bucket is then judged alone, so one that is
	// reported may be closed by the account.
	AccountSettingsRead bool
	// ObjectACLs are the ARNs of the buckets where an object can have a public
	// ACL of its own. The snapshot has no object ACLs, so there public_read is
	// left out, for Stave to call it undecided, unless a policy makes it true.
	ObjectACLs []string

	assets []transform.Asset
	grants map[string][]Grant
}

// Transform reads the snapshot and maps every bucket. A missing or unknown
// value is an input ContractError naming each bucket.
func Transform(ctx context.Context, db *sql.DB, opt Options) (*Snapshot, error) {
	meta, err := CheckSchema(ctx, db)
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{CapturedAt: meta.CapturedAt, AccountID: meta.AccountID, ToolVersion: opt.ToolVersion, CollectedBy: opt.CollectedBy,
		assets: []transform.Asset{}, grants: map[string][]Grant{}}
	if err := db.QueryRowContext(ctx, "SELECT count(*) > 0 FROM s3_account_settings").Scan(&snap.AccountSettingsRead); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, transformSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var bad transform.Violations
	for rows.Next() {
		var arn, policy, code, message sql.NullString
		var restricted, aclsCount, aclLists sql.NullBool // NULL only beside a fault
		if err := rows.Scan(&arn, &policy, &restricted, &aclsCount, &aclLists, &code, &message); err != nil {
			return nil, err
		}
		if code.Valid {
			bad.Add(code.String, "%s", message.String)
			continue
		}
		var doc policydoc.Document // without statements if the bucket has no policy
		if policy.Valid {
			var faults transform.Violations
			if doc, faults = policydoc.Parse(arn.String+" policy", policy.String, policydoc.Resource); faults != nil {
				bad = append(bad, faults...)
				continue
			}
		}
		snap.add(arn.String, doc, restricted.Bool, aclsCount.Bool, aclLists.Bool)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := bad.Err("input", inputContract); err != nil {
		return nil, err // every bad row, not only the first
	}
	return snap, nil
}

// add decides both fields of one bucket and keeps the grants behind them. It
// leaves public_read out where an object ACL we can't see could make it true.
func (s *Snapshot) add(arn string, doc policydoc.Document, restricted, aclsCount, aclLists bool) {
	access := map[string]any{}
	for _, f := range []struct {
		name    string
		actions []string
		objects bool
	}{{"public_read", readActions, true}, {"public_list", listActions, false}} {
		before := len(s.grants[arn])
		if !restricted {
			for _, statement := range publicStatements(doc, arn, f.actions, f.objects) {
				s.grants[arn] = append(s.grants[arn], Grant{f.name, "policy", statement})
			}
		}
		// The policy's Deny stops what the ACL gives too.
		if !f.objects && aclLists && !(denied(doc, listActions[0], arn) && denied(doc, listActions[1], arn)) {
			s.grants[arn] = append(s.grants[arn], Grant{f.name, "acl", ""})
		}
		if open := len(s.grants[arn]) > before; open || !f.objects || !aclsCount {
			access[f.name] = open
		}
	}
	if aclsCount {
		s.ObjectACLs = append(s.ObjectACLs, arn)
	}
	s.assets = append(s.assets, transform.Asset{ID: arn, Type: "aws_s3_bucket", Vendor: "aws",
		Properties: map[string]any{"storage": map[string]any{"access": access}}}) // no storage.kind: with it, Stave reports what was not collected as missing
}

// Grants returns every open way into a bucket: none if both fields are false.
func (s *Snapshot) Grants(bucketARN string) []Grant { return s.grants[bucketARN] }

// Reader returns the snapshot as obs.v0.1 JSON, for stave.Apply.
func (s *Snapshot) Reader() (io.Reader, error) {
	return transform.Observation(s.CapturedAt, transform.GeneratedBy{
		SourceType: "steampipe.sqlite", Tool: "s3-transform", Provider: "aws", ToolVersion: s.ToolVersion, CollectedBy: s.CollectedBy,
	}, s.assets)
}

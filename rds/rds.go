package rds

import (
	"context"
	"database/sql"
	_ "embed"
	"io"
	"strings"

	"github.com/sufield/transform"
	"github.com/sufield/transform/internal/sgrule"
)

//go:embed transform.sql
var transformSQL string

// Options tunes Transform.
type Options struct {
	ToolVersion string // the transform build, written as generated_by.tool_version; empty omits it
	CollectedBy string // ARN of the credentials that collected the snapshot, written as generated_by.collected_by; empty omits it
}

// Database is what the observation doesn't say about one database instance.
type Database struct {
	Engine  string // as RDS names it, such as mysql or aurora-mysql
	Cluster string // the cluster it belongs to, "" if none

	// MaybeAWSOwnedKey is why storage_encrypted is not in the observation: RDS
	// says false for an Aurora cluster that is encrypted with a key that AWS
	// owns, the default of new clusters, as for one that isn't encrypted. Only
	// StorageEncryptionType tells, and the snapshot doesn't have it.
	// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html
	MaybeAWSOwnedKey bool

	Port int // 0 if the snapshot doesn't have it

	// Inbound is what the rules of all its security groups together say about
	// Port. It is the widest answer in Rules.
	Inbound Inbound
	Rules   []Rule // every rule that counts, or may count, for Port
}

// Snapshot is the transformed observation.
type Snapshot struct {
	CapturedAt  string
	AccountID   string
	ToolVersion string
	CollectedBy string

	assets    []transform.Asset
	databases map[string]Database
}

// Transform reads the snapshot and maps every database instance. A missing or
// unknown value is an input ContractError naming each instance or group.
func Transform(ctx context.Context, db *sql.DB, opt Options) (*Snapshot, error) {
	meta, err := CheckSchema(ctx, db)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, sgrule.SQL+transformSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	snap := &Snapshot{CapturedAt: meta.CapturedAt, AccountID: meta.AccountID, ToolVersion: opt.ToolVersion, CollectedBy: opt.CollectedBy,
		assets: []transform.Asset{}, databases: map[string]Database{}}
	var bad transform.Violations
	for rows.Next() {
		var arn, engine, cluster, group, protocol, peer, code, message sql.NullString
		var public, encrypted, known sql.NullBool
		var port, from, to sql.NullInt64
		if err := rows.Scan(&arn, &public, &encrypted, &engine, &cluster, &port, &group, &known, &protocol, &from, &to, &peer, &code, &message); err != nil {
			return nil, err
		}
		if code.Valid {
			bad.Add(code.String, "%s", message.String)
			continue
		}
		d, seen := snap.databases[arn.String]
		if !seen {
			d = Database{Engine: engine.String, Cluster: cluster.String, Port: int(port.Int64), Inbound: NoPublic,
				MaybeAWSOwnedKey: strings.HasPrefix(engine.String, "aurora") && !encrypted.Bool}
			encryption := map[string]any{}
			if !d.MaybeAWSOwnedKey {
				encryption["storage_encrypted"] = encrypted.Bool
			}
			snap.assets = append(snap.assets, asset(arn.String, public.Bool, encryption))
		}
		r := Rule{group.String, protocol.String, int(from.Int64), int(to.Int64), peer.String, NotCertain}
		counts := !known.Bool // what a group that isn't in the snapshot lets in, nobody knows
		if protocol.Valid {
			says, ok := r.says()
			if !ok {
				bad.Add("E_RULE_UNREADABLE", "%s: security group %s lets in %q, which is not a range", arn.String, r.Group, r.Peer)
			}
			var sure bool
			if counts, sure = sgrule.Covers(r.Protocol, r.FromPort, r.ToPort, d.Port); sure || says == NoPublic {
				r.Inbound = says
			}
		}
		if counts {
			d.Rules = append(d.Rules, r)
			if width[r.Inbound] > width[d.Inbound] {
				d.Inbound = r.Inbound
			}
		}
		snap.databases[arn.String] = d
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := bad.Err("input", inputContract); err != nil {
		return nil, err // every bad row, not only the first
	}
	return snap, nil
}

// asset is one database instance. encryption is empty if storage_encrypted can't
// be told.
func asset(arn string, public bool, encryption map[string]any) transform.Asset {
	return transform.Asset{ID: arn, Type: "aws_rds_instance", Vendor: "aws",
		Properties: map[string]any{"database": map[string]any{
			"kind":       "rds_instance",
			"access":     map[string]any{"publicly_accessible": public},
			"encryption": encryption,
		}}}
}

// Database returns what the snapshot says about one instance beside the
// observation, or the zero value if it isn't in the snapshot.
func (s *Snapshot) Database(arn string) Database { return s.databases[arn] }

// Reader returns the snapshot as obs.v0.1 JSON, for stave.Apply.
func (s *Snapshot) Reader() (io.Reader, error) {
	return transform.Observation(s.CapturedAt, transform.GeneratedBy{
		SourceType: "steampipe.sqlite", Tool: "rds-transform", Provider: "aws", ToolVersion: s.ToolVersion, CollectedBy: s.CollectedBy,
	}, s.assets)
}

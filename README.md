# transform

Go library that turns captured cloud data into Stave obs.v0.1 observations
for `stave.Apply`. One subpackage per service; the root holds what they
share.

```
transform/            shared: stage contracts, ContractError, obs.v0.1 envelope
  contract.go         PipelineSchema, ContractError, Violations, ExitCode
  obs.go              Asset, GeneratedBy, Observation
  pipeline.schema.json
iam/                  IAM privilege escalation (today's only service)
```

Services import the root package, never the reverse. A new service (s3/,
kms/) is a sibling of iam/.

## iam

Reads an IAM snapshot (SQLite tables captured by the privesc app in
stave-labs, `workshop/emulator/apps/privesc`) and decides, for each user and
role, which of the Bishop Fox privilege-escalation paths (the 30, plus
privesc2) and the lateral paths iam-015 and iam-018 are open, with the
evidence for each: policy, statement, action, targets, latent capability and
conditions it cannot settle.

```go
snap, err := iam.Transform(ctx, db, iam.Options{}) // db: *sql.DB on the snapshot
r, err := snap.Reader()                            // obs.v0.1 JSON
grants := snap.Evidence(assetARN, "create_access_key")
admins := snap.Admins()                            // already admin, not escalating
```

- `iam/schema.go`: the tables (schema version 2, with `iam_policy_version`)
  and `_snapshot_meta`, checked by `CheckSchema`.
- `_snapshot_meta.source` says how the snapshot was made, `steampipe` or
  `gaad` (GetAccountAuthorizationDetails, every page), and is written as
  `generated_by.source_type` (`steampipe.sqlite`, `gaad.sqlite`). A database
  that does not say is treated as `steampipe`; any other value is an input
  error, and so is a `gaad` database without `complete = 1`.
- Data is combined only in SQL (`iam/iam.go`: `policiesSQL`, `boundarySQL`,
  `ownPoliciesSQL`; `iam/contract.go`: `principalCountsSQL`). Go reads one
  row set per question and evaluates policy logic; it never joins tables.
- `identity.policies` carries every statement that applies to the principal:
  `attached_policies`, `inline_policies` and `group_policies` (attached and
  inline policies of a user's groups). All three are always there. An empty
  list means none, never "not collected": capture must fail on a refused
  call, as the privesc app's does. `CheckOutput` counts every statement.
- Steampipe reads only the first page of some lists, so 100 or more groups
  on a user, or inline or attached policies on a user or a group, is an
  input error, unless the source is `gaad`. A user's group that the
  snapshot lacks is always one.
- `Options.ToolVersion` is written as `generated_by.tool_version`.
  `transform.GeneratedBy` has only the keys Stave's obs.v0.1 schema allows.
- `iam/paths.json` (embedded): one row per path, from pathfinding.cloud.
- Decision rules are in the privesc app's README (stave-labs,
  `workshop/emulator/apps/privesc/README.md`).
- `iam.Captured(ctx, db)` exports the tables as the `CapturedIAM` document;
  `iam.CheckOutput` runs the checks a schema cannot express. Both contracts
  are in `transform.PipelineSchema`; validation itself needs a JSON Schema
  validator, which this standard-library-only module leaves to the caller
  (the app's `contract/` package).
- `iam/not_collected.json`: escalation fields Stave's controls read that the
  catalog does not produce, each with a reason.
- `iam/policy.go` parses AWS policy JSON. S3, KMS and SQS policies use the
  same grammar: lift it into a shared package when a second service needs it.

## Build and test

Standard library only; the caller picks the SQLite driver (the app uses cgo
`mattn/go-sqlite3`, these tests use pure-Go `modernc.org/sqlite`).
`go test ./...` needs no emulator and checks that every package imports only
the standard library and this module.

The privesc app uses this module through a
`replace github.com/sufield/transform => <path to this checkout>` line in its
`go.mod`.

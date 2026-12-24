# transform

Go library that turns captured cloud data into Stave observations. Today it reads an IAM snapshot (SQLite tables captured by the
privesc app in stave-labs, `workshop/emulator/apps/privesc`) and decides, for each user and role, which of
the Bishop Fox privilege-escalation paths (the 30, plus privesc2) and the
lateral paths iam-015 and iam-018 are open, with the evidence
for each: policy, statement, action, targets, latent capability and
conditions it cannot settle. It writes the result as an obs.v0.1
observation for `stave.Apply`.

```go
snap, err := transform.IAM(ctx, db, transform.Options{}) // db: *sql.DB on the snapshot
r, err := snap.Reader()                                   // obs.v0.1 JSON
grants := snap.Evidence(assetARN, "create_access_key")
admins := snap.Admins()                                   // already admin, not escalating
```

- Standard library only; the caller picks the SQLite driver (the app uses
  cgo `mattn/go-sqlite3`, these tests use pure-Go `modernc.org/sqlite`).
- `schema.go`: the tables (schema version 2, with `iam_policy_version`)
  and `_snapshot_meta`, checked by `CheckSchema`.
- Data is combined only in SQL (`iam.go`: `policiesSQL`, `boundarySQL`,
  `ownPoliciesSQL`; `contract.go`: `principalCountsSQL`). Go reads one row
  set per question and evaluates policy logic; it never joins tables.
- `Options.ToolVersion` is written as `generated_by.tool_version`.
  `generated_by` carries only the keys Stave's obs.v0.1 schema allows.
- `paths.json` (embedded): one row per path, from pathfinding.cloud.
- Decision rules are in the privesc app's README (stave-labs,
  `workshop/emulator/apps/privesc/README.md`).
- `pipeline.schema.json` (embedded as `PipelineSchema`): the capture and
  transform contracts. `Captured(ctx, db)` exports the tables as the
  `CapturedIAM` document; `CheckOutput` runs the checks a schema cannot
  express; `ContractError` and `ExitCode` (2 input, 4 output) report a
  broken contract. Validation itself needs a JSON Schema validator, which
  this standard-library-only package leaves to the caller (the app's
  `contract/` package).
- `not_collected.json`: escalation fields Stave's controls read that the
  catalog does not produce, each with a reason.

`go test ./...` needs no emulator. The privesc app uses this module through a
`replace github.com/sufield/transform => <path to this checkout>` line in its
`go.mod`.

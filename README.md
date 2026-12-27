# transform

Go library that turns captured cloud data into Stave obs.v0.1 observations
for `stave.Apply`. One subpackage per service; the root holds what they
share.

```
transform/            shared: stage contracts, ContractError, obs.v0.1 envelope
  contract.go         PipelineSchema, ContractError, Violations, ExitCode
  obs.go              Asset, GeneratedBy, Observation
  pipeline.schema.json
iam/                  IAM privilege escalation
ec2/                  public EC2 instances that still allow IMDSv1
```

Services import the root package, never the reverse. A new service (s3/,
kms/) is a sibling of iam/ and ec2/; they never import each other.

## iam

Reads an IAM snapshot (SQLite tables captured by the privesc app in
stave-labs, `workshop/emulator/apps/privesc`) and decides, for each user and
role, which of the Bishop Fox privilege-escalation paths (the 30, plus
privesc2) and the lateral paths iam-015 and iam-018 are open, with the
evidence for each: policy, statement, action, how the statement covers the
action, targets, latent capability and conditions it cannot settle.

```go
snap, err := iam.Transform(ctx, db, iam.Options{}) // db: *sql.DB on the snapshot
r, err := snap.Reader()                            // obs.v0.1 JSON
grants := snap.Evidence(assetARN, "create_access_key")
doc, ok := snap.Document(grants[0].Policy)         // that policy as plain JSON
admins := snap.Admins()                            // already admin, not escalating
```

**transform interprets policies; libraries that use its evidence don't.** A
`Grant` says all they need to know about a statement:

- `StatementIndex`: its position in the policy, from 0. `Statement` is its Sid,
  and two statements can share one.
- `Match`: how it covers the action.
  - `named`: every pattern that covers it is the action's exact name.
  - `wildcard`: at least one pattern covers it through `*` or `?`.
  - `not_action`: a `NotAction` that doesn't list it.

`snap.Document(policy)` returns a policy that a `Grant` names (managed, inline
or trust) as captured, URL-decoded if it was stored encoded. `StatementIndex`
counts in its `Statement`; one that is a single object is statement 0.
`StatementIndex` and `Match` are Go fields only: they are not in the
observation's `granted_by`, nor in a `Grant` written as JSON.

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
- Policy variables in `Resource` and `NotResource` are read as AWS does: only
  in a policy with Version 2012-10-17, and in any case. `${aws:username}` is the
  user's name. A variable whose value the snapshot can't tell is undecided, like
  a condition: the grant stays, with `Resource:${aws:PrincipalTag/team}` in
  `undecided_conditions` (`Deny Resource:...` for a Deny, which doesn't block).
- privesc2 is open when a non-default version of the caller's policy could give
  more access: it allows an action on a resource that no Allow of the default
  covers, or lacks a Deny that the default has. What can't be decided counts as
  more.
- Transform refuses a policy that doesn't follow AWS's grammar, such as one with
  a misspelled or repeated key: it is an input error that names the policy.
- `iam/policy.go` parses AWS policy JSON. S3, KMS and SQS policies use the
  same grammar: lift it into a shared package when a second service needs it.

## ec2

Reads EC2 instances from SQLite (`ec2_instance`, `_snapshot_meta`) and writes
one `aws_ec2_instance` asset for each that is not terminated or shutting down.
The mapping is one SQL file, `ec2/transform.sql`.

```go
snap, err := ec2.Transform(ctx, db, ec2.Options{}) // db: *sql.DB on the snapshot
r, err := snap.Reader()                            // obs.v0.1 JSON, for stave.Apply
```

```json
{"compute":{"kind":"instance","network":{"has_public_ip":true,"imdsv2_required":false}}}
```

`imdsv2_required: true` means: IMDSv1 can't be used on this instance, because
tokens are required or the metadata service is off. A missing or unknown state,
`HttpTokens` or `HttpEndpoint` is an input error that names the instance.

## Build and test

Standard library only; the caller picks the SQLite driver (the app uses cgo
`mattn/go-sqlite3`, these tests use pure-Go `modernc.org/sqlite`).
`go test ./...` needs no emulator and checks that every package imports only
the standard library and this module.

`ec2/stavetest` runs ec2's output through Stave. It is its own module, so that
this one never lists Stave, and needs its own command:
`cd ec2/stavetest && go test ./...`. CI runs both.

The privesc app uses this module through a
`replace github.com/sufield/transform => <path to this checkout>` line in its
`go.mod`.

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
s3/                   S3 buckets that anyone can read or list
lambda/               Lambda function URLs that take unsigned requests
rds/                  RDS databases that are publicly accessible or not encrypted
vpc/                  security groups that open SSH to private addresses
internal/policydoc/   the strict parser of AWS policy JSON, for iam, s3 and lambda
internal/sgrule/      the inbound rules of security groups, for rds and vpc
```

Services import the root package, never the reverse. A new service (kms/) is
a sibling of iam/, ec2/, s3/, lambda/, rds/ and vpc/; they never import each other.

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
admins := snap.Admins()                            // surely have full access (has_admin_access is true)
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
- **`identity.policies.has_admin_access`** (`iam/admin.go`) says whether a user or role has
  full access. It needs an `Allow` of every action (`*` or `*:*`), or one with `NotAction`, on
  `Resource: "*"`. Then the 29 IAM actions that can take over the account decide (`takeover`:
  they add a policy, remove a block, make a user, role or group, make or change a key or
  password, change a trust policy or pass a role):

  | Of those, the principal may do on `*` | `has_admin_access` |
  |---|---|
  | all | `true`, also if other actions are denied or excluded, such as `s3:GetBucketPolicy` |
  | some, or a `Deny` covers only some IAM resources | left out |
  | none, such as with AWS's `PowerUserAccess` or a `Deny` of `iam:*` | `false` |

  - It is also left out if an `Allow` with a `Condition` that can't be decided makes the
    difference. Left out never means `false`: Stave reports the control as undecided.
  - A `Deny` with such a `Condition` is no protection, as elsewhere. So `*` with the common
    `Deny` of everything without MFA is `true`.
  - The permissions boundary has to allow as much, by the same rule.
  - Every path is closed only for who may do everything, without any `Deny` and without a
    boundary that takes something away: there is nothing to escalate to. **Another admin keeps
    its open paths.** `CTL.IAM.POLICY.ADMIN.001` covers only users, so a role with `*` and one
    denied action would otherwise lose the findings of its paths and get none instead.
- Steampipe reads only the first page of some lists, so 100 or more groups
  on a user, or inline or attached policies on a user or a group, is an
  input error, unless the source is `gaad`. A user's group that the
  snapshot lacks is always one.
- `Options.ToolVersion` is written as `generated_by.tool_version`.
  `transform.GeneratedBy` has only the keys Stave's obs.v0.1 schema allows.
- `iam/paths.json` (embedded): one row per path, from pathfinding.cloud. It names 37
  controls, and 35 of them exist in Stave's catalog. The two that don't are
  `CTL.IAM.ESCALATE.ATTACHUSERPOLICY.ACCESSKEY.001` and
  `CTL.IAM.ESCALATE.PUTUSERPOLICY.ACCESSKEY.001`, for iam-015 and iam-018: the caller
  has to supply them, as the privesc app does.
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
- A path that uses what its target has (`compare` in `paths.json`: access keys,
  login profiles, group membership, trust policies, `sts:AssumeRole` and
  `iam:PassRole`) counts only targets that could give the principal more access than
  it has. `granted_by` lists no others. A target gives more if one of these is true:
  - It is allowed something that the principal isn't: the principal's policies don't
    allow it, a `Deny` of the principal that the target doesn't have blocks at least a
    part of it, or the principal's permissions boundary doesn't allow all of it.
    Variables in the target's policies are read as the target.
  - It can assume a role that gives more, directly or through other roles.
  - The principal can raise it: attach or put a policy on it or on one of its groups,
    or create a version of a policy attached to it.
  - The principal can remove or replace a `Deny` or the boundary of the target, and
    that gives the target something the principal doesn't have (`iam/unblock.go`):

    | What blocks the target | The principal may do one of these |
    |---|---|
    | a policy on the user or role | `iam:DetachUserPolicy` or, inline, `iam:DeleteUserPolicy`, on the user |
    | its boundary | `iam:DeleteUserPermissionsBoundary` or `iam:PutUserPermissionsBoundary`, on the user |
    | a policy of its group | `iam:DetachGroupPolicy`, `iam:DeleteGroupPolicy` or `iam:RemoveUserFromGroup`, on the group |
    | a customer-managed policy or boundary | `iam:CreatePolicyVersion` on the policy, or `iam:SetDefaultPolicyVersion` if another version gives more |

    For a role the actions have `Role` in place of `User`. What a policy allows goes with
    its `Deny` when it is detached, deleted or left with its group. The same holds for
    each role that the target can assume, and for a block that keeps it from a role.
- A target that is allowed nothing gives nothing by itself: that it lacks a `Deny` or a
  boundary of the principal is not more access. So a `Deny` that keeps the principal from
  a strong role closes the path, also if a harmless role is left, unless the principal can
  remove that `Deny`.
- **A principal that can remove its own `Deny` or boundary** (`iam/states.go`,
  `iam/open.go`): each path is open if it is open once the principal has removed what it
  can. It may do that with the actions of the table above on itself, its groups, its
  policies and its boundary, or write an inline policy anew (`iam:PutUserPolicy`,
  `iam:PutRolePolicy`, `iam:PutGroupPolicy`).
  - Removing one `Deny` can allow removing the next. One that also blocks its own removal
    stays.
  - An `Allow` goes with its `Deny` when the policy is deleted or detached, and so does
    what a group allowed when the principal leaves it. What the principal could do before
    a removal still counts after it.
  - `permission_delta` names the removals, only if the path needs them.
- **Changing a role** (`usable` in `paths.json`: iam-005 and iam-009, and the fields of
  their other controls) counts only if the role is the principal itself or one that it can
  come to act as (`iam/usable.go`): assume it, change its trust policy, pass it to a service
  that it trusts, or do so through another user or role that the principal can take over.
  If the snapshot can't tell, the role counts: it trusts a service, and the principal may
  use a path whose resources aren't in the snapshot, such as the code of functions.
- **Roles that only AWS can change** are no targets for a change of the role, and can't be
  raised or unblocked: service-linked roles (`/aws-service-role/`) and those of IAM Identity
  Center (`/aws-reserved/sso.amazonaws.com/`). Assuming or passing them counts as before,
  and so does a new version of a customer-managed policy that they have.
- **What the principal can create is a target too** (`create` in `paths.json`,
  `iam/create.go`): a new user, role or group, which starts without policies.
  - One name must fit every action: creating it, those of the path and, if the path
    compares, one that gives it more access. Create on `role/app-*` and attach on
    `role/other-*` is closed. A name with a path counts, one that is taken doesn't.
  - The principal writes the trust policy of a new role, so it can trust the principal or
    any service. That is why a new role is no target for `iam:UpdateAssumeRolePolicy` and
    `sts:AssumeRole`. Creating alone opens nothing.
  - Another user or role that the principal can act as may create it. If the principal first
    has to give that one the permission, only the path that gives it is open.
  - A role that the principal can delete (`iam:DeleteRole`, and `iam:DetachRolePolicy` or
    `iam:DeleteRolePolicy` if it has policies) and create again counts as new.
  - `latent` names it: `can reach a new role, such as <arn>, which doesn't exist yet`, or
    `which takes the place of the one that exists`. The ARN is an example and never in
    `targets`, which has only what exists. `permission_delta` says who makes it and how.
  - A `Condition` that can't be decided counts as open, such as one on
    `iam:PermissionsBoundary`. It is in `undecided_conditions` after its action:
    `iam:CreateRole StringEquals:iam:PermissionsBoundary`. A `Condition` on a key that the
    action never has, such as `iam:PolicyARN` for `iam:CreateRole`, is decided as AWS does.
- **An existing user that gives nothing by itself** counts for access keys and login profiles
  if the principal can put it in a group that gives more (`iam:AddUserToGroup`).
- `permission_delta`, beside `granted_by`, lists what these targets give together, how a new
  target is made, and the removals of the principal's own blocks. Paths that don't use what a
  target has carry it only for the last two:
  - what they are allowed and why it is more, as
    `s3:GetObject on arn:aws:s3:::b/* (the principal's policies don't allow all of it)`,
    `iam:CreateAccessKey (the principal is denied it)` or
    `s3:* (the principal's permissions boundary doesn't allow all of it)`. If the `Deny`
    has a `Condition`, it says `(the principal is denied it, with a Condition)`;
  - `it can assume <role>`: that role gives more;
  - `the principal can iam:AttachUserPolicy on <user>`: how it can raise the target;
  - `the principal can iam:DetachUserPolicy on <user>, which removes its Deny`: how it can
    take a block off the target, or off a role that the target can assume. If several
    blocks hide the same thing, each has its own entry;
  - `the principal can iam:DeleteUserPolicy on <itself>, which removes its own Deny`: how it
    can first take a block off itself;
  - `the principal can iam:CreateRole on <role>, which makes a role that trusts whom the
    principal wants`, or `the principal can act as <user>, which can iam:CreateRole on ...`:
    how a new target is made;
  - `the principal can iam:AddUserToGroup on <group>, which gives <user> more access`.
- **`reaches`** (`iam/reach.go`), beside `granted_by`, says the most that the principal can
  reach through an open path. It is a fact, not a severity:

  | `reaches` | The path leads to |
  |---|---|
  | `admin` | full access: someone for whom `has_admin_access` is `true` |
  | `unknown` | something that the snapshot doesn't have |
  | `sensitive` | someone who may read, open, destroy or remove a guard, on any resource. Read: stored data, such as secrets. Open: let themselves or others read it, such as by `s3:PutBucketPolicy`. Destroy: delete stored data, its backups or its key, turn off logging, monitoring or threat detection, or stop what runs, such as by `s3:DeleteBucket`, `cloudtrail:StopLogging` or `ec2:TerminateInstances`. Remove a guard: take away or weaken what protects stored data, its backups or the account, such as by `organizations:DetachPolicy`, `backup:DeleteBackupVaultLockConfiguration` or `s3:DeleteBucketPolicy`, which can remove a `Deny`. The actions are in `iam/sensitive.json` |
  | `limited` | anything else, such as writing logs |

  - The highest one counts, in the order of the table, for all targets of the path and for all
    paths that share a field. So `unknown` hides `sensitive`: the part that isn't known may
    be more. If someone on the path surely reads or opens stored data, `stored_data` beside it
    says who and by which action, such as `arn:aws:iam::111122223333:role/x may s3:GetObject`.
    It is one example. Surely means that no `Condition` which the snapshot can't decide is in
    the way and that the `Allow` has a resource of the right type that isn't denied. Above the
    search limit only the targets themselves are looked at, so it can be absent. It is only
    about reading and opening: if all that is sure is a deletion or a guard that
    can be removed, it is absent too.
  - It follows each chain to the end: roles that the target can assume, pass or change, keys
    that it can make, policies that it can attach, and what it can create. Passing an admin
    role is `admin`, and so is a target that can create a role and give it a policy.
  - What the principal can do to the target counts too, such as putting it in a group. So do
    its own permissions, if they and the target together lead further than each alone. If full
    access takes several paths and none leads there otherwise, each path to someone who can
    change others is `admin`.
  - What the principal may read itself, or reach by another path, doesn't count.
  - A path that adds a policy to its target gives it everything that its `Deny` and boundary
    leave, also if a `Condition` on `iam:PolicyARN` may allow only some policies.
  - `unknown` are: the paths that use existing resources of other services, such as the
    role of a function (`lambda:UpdateFunctionCode`) or of an instance; a target that may use
    such a path; one that may assume a role of another account, also through
    `Resource: "*"`; one that may pass a role to a service that no path uses; and a path that
    was not worked out fully, unless one of its targets is surely an admin.
  - `iam/sensitive.json` says how its actions were chosen, what each reads, opens, destroys
    or guards and which are left out, with the reason.
  - **It is about IAM policies only.** A resource policy, such as one on a bucket, a key or a
    secret, can let the target read more, and transform doesn't see it. So `limited` can be
    too low.
- **transform compares IAM policies only.** A resource policy, such as one on a bucket
  or a key, can give the target more, and transform doesn't see it: a target that gets
  its access only that way counts as harmless.
- What can't be decided counts as more. So does a `Condition` that both have, unless it
  is only about `aws:RequestedRegion` or `aws:SecureTransport`: any other, such as MFA,
  may be true for one caller and false for the other.
- What the target's own boundary doesn't allow, or its own `Deny` blocks, doesn't count,
  unless the principal can remove that block.
  A `Deny` that blocks only a part of an action pattern on a resource pattern, or that has
  another `Condition`, isn't taken off, so a target that is blocked can still count.
- Who joins a group keeps its own policies, `Deny` and boundary, but for those that it can
  remove, so only what the group adds, and they don't block, counts.
- If no user, role or group gives more, and the principal can't make one that does, such a
  path is closed, also with `Resource: "*"`: the snapshot has all of them. The same holds for iam-005 and iam-009 if the account has
  roles, but none that counts. Other paths that add a policy, and those on resources of
  other services, still have the `latent` form.
- What stays undecided or isn't followed:
  - A principal that could first give itself the permission to remove its `Deny`: only the
    path that gives it, such as iam-007, is open.
  - What only another version of the principal's own policy allows: privesc2 says it, the
    other paths don't.
  - The actions of one path must be allowed at the same time, not one before a removal and
    another after it.
  - Whether the principal can use a role that trusts a service which no path uses: it counts
    if the principal may pass it (`iam:PassRole`). A role that trusts only an identity
    provider doesn't count.
  - The search in one account is limited to 60 million steps (`iam/bound.go`), a few
    seconds. A path that reaches the limit counts as open, and `latent` says `not worked out
    fully, so it counts as open`. `targets` then has what was found before, which is true but
    may not be all. Only a path that is surely closed without a search stays closed: the
    principal has no `Allow` for one of its actions, or a block that it can't remove covers
    every resource. Half of the steps are shared equally between the users and roles, so one
    of them can't take all. The limit counts steps and not time, so the same snapshot always
    gives the same observation. An account of 200 users, 300 roles, 20 groups and 50
    policies, a third of whose users can change others, takes 50 million.
  - Above 200 ways to combine the removals of one principal, it counts as if all blocks
    were gone and each `Allow` stayed. Above 32 mixes of groups that a user could be put
    in, that user counts as able to do everything that its blocks allow. If 5000
    beginnings of a name don't tell whether one fits all patterns, the path counts as
    open, and `latent` has an ARN that ends in `*`.
  - `reaches` can be too high for `put_user_policy` on another user: it counts as if the
    principal could act as that user, although it may have no way to.
  - `reaches` can be too low for who may read how a function is set up
    (`lambda:GetFunctionConfiguration`): its environment variables can contain secrets, but
    that isn't `sensitive`, because each role that monitors an account may do it.
    `lambda:GetFunction` is, because it returns the source code.
  - `reaches` can be too low for ordinary writes, such as `s3:PutObject` and
    `dynamodb:PutItem`: they are `limited`, but they can overwrite data.
    `dynamodb:BatchWriteItem` is `sensitive`, because it can also delete.
  - `reaches` can be too low for four things that weaken a guard but that many users or
    deploy roles may do, so they aren't `sensitive`: turning off an MFA device
    (`iam:DeactivateMFADevice`, also of another user), opening a security group (such as
    `ec2:AuthorizeSecurityGroupIngress` and `ec2:ModifySecurityGroupRules`), attaching
    another one (such as `ec2:ModifyNetworkInterfaceAttribute` and
    `elasticloadbalancing:SetSecurityGroups`), and changing an API (`apigateway:PATCH` and
    `apigateway:PUT`), which can also turn off its log or its authorizer.
  - A server with AWS's policy for the CloudWatch agent (`CloudWatchAgentServerPolicy`) is
    `sensitive`: `logs:PutRetentionPolicy` on `*` can make every log in the account expire.
    Its `ssm:GetParameter` would be enough too, although it only covers parameters whose
    name starts with `AmazonCloudWatch-`.
  - `limited` can be too low for services that weren't gone through for actions that destroy
    or remove a guard. `not_gone_through` in `iam/sensitive.json` names all 288 of them by
    prefix. The larger ones are App Mesh, AppConfig, AppFlow, Athena, Bedrock AgentCore,
    Billing and Budgets, Clean Rooms, CloudSearch, CodeCatalyst, CodeDeploy, Comprehend,
    Connect, Control Tower, Data Pipeline, DataSync, DataZone, Direct Connect, EBS direct
    APIs, Elastic Disaster Recovery, EMR on EKS, FinSpace, Fraud Detector, GameLift, Greengrass,
    HealthOmics, IAM Identity Center, Image Builder, IoT and IoT SiteWise, IVS, Kendra, Lake
    Formation, Lex, License Manager, Managed Blockchain, the Elemental media services,
    Network Manager, OpsWorks, Outposts, Personalize, Pinpoint, Q Business, QuickSight, RAM,
    Rekognition, Resource Groups, Roles Anywhere, Service Catalog, SES, SWF, Systems Manager
    Incident Manager, Transcribe, Verified Permissions, Well-Architected and X-Ray. A few of
    their actions are in the lists, such as those of Control Tower that disable a control.
  - In the services that were gone through, actions that change a setting were looked at by
    name only, so `limited` can be too low there too. Tags don't count, although a policy or a
    backup plan can depend on them.
  - A role that can add users to a group is compared with what it has as captured. If it can
    also switch its own policy to a version that allows as much as the group does,
    `add_user_to_group` is still open, which is too much.
  - What the principal could make or change besides: rename a user or group
    (`iam:UpdateUser`, `iam:UpdateGroup`) so that other `Resource` patterns fit it, create a
    policy, an instance profile or an identity provider, or give a function another role.
- Transform refuses a policy that doesn't follow AWS's grammar, such as one with
  a misspelled or repeated key: it is an input error that names the policy.
- `internal/policydoc` parses AWS policy JSON, for iam, s3 and lambda. KMS and
  SQS policies use the same grammar.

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

## s3

Reads S3 buckets from SQLite (`s3_bucket`, `s3_account_settings`,
`_snapshot_meta`) and writes one `aws_s3_bucket` asset for each. `s3/transform.sql`
reads the rows, `s3/policy.go` the bucket policies.

```go
snap, err := s3.Transform(ctx, db, s3.Options{}) // db: *sql.DB on the snapshot
r, err := snap.Reader()                          // obs.v0.1 JSON, for stave.Apply
ways := snap.Grants(bucketARN)                   // each open way in: field, policy or acl, statement
```

```json
{"storage":{"access":{"public_read":true,"public_list":true}}}
```

Both fields are about anyone on the internet, without credentials:

- `public_read`: the bucket policy lets them read objects, and
  `RestrictPublicBuckets` is off.
- `public_list`: the same for the list of objects, or the ACL gives them READ or
  FULL_CONTROL and `IgnorePublicAcls` is off. READ on a bucket is its list, never
  the content of its objects.
- `public_read` is left out, so that Stave calls it undecided, if the policy
  doesn't make it true but an object's own ACL could: `IgnorePublicAcls` is off
  and the ownership setting isn't `BucketOwnerEnforced`.
- The other two settings, `BlockPublicAcls` and `BlockPublicPolicy`, only refuse
  new public grants. They close nothing that is open.
- A setting counts if it is on for the bucket or for the account.
- A `Condition` closes a statement only with a fixed value that S3 itself accepts
  as non-public, such as one VPC or a narrow IP range. A `Deny` closes one only if
  it has no `Condition` and covers all of it. What is not certain counts as open.
- A missing or unknown setting, ACL, ownership rule or policy is an input error
  that names the bucket.

Not covered:

- Access points: they have policies of their own, which are not read.
- Object ACLs: they are not read, and `snap.ObjectACLs` lists the buckets where
  one could make an object public.
- The account-wide block: if `s3_account_settings` has no row, the bucket is
  judged alone and `snap.AccountSettingsRead` is false.
- Grants to every AWS account (`AuthenticatedUsers`): they are not reported,
  because they need credentials.

## lambda

Reads Lambda functions from SQLite (`lambda_function`, `lambda_alias`,
`_snapshot_meta`) and writes one `aws_lambda_function` asset for each function.
`lambda/transform.sql` reads the rows, `lambda/policy.go` the policies.

```go
snap, err := lambda.Transform(ctx, db, lambda.Options{}) // db: *sql.DB on the snapshot
r, err := snap.Reader()                                  // obs.v0.1 JSON, for stave.Apply
urls := snap.URLs(functionARN)                           // each URL: alias, AuthType, what the policy says
```

```json
{"compute":{"kind":"function","function_url":{"configured":true,"auth_type_none":true}}}
```

- `configured`: the function or one of its aliases has a URL. Steampipe shows the
  URL of an alias only in `aws_lambda_alias`: the function's own row says NULL, as
  if there were none. So `lambda_alias` is part of the snapshot.
- `auth_type_none`: at least one of those URLs has AuthType `NONE`. It is left out
  if there is no URL.
- NULL in `url_config` or `policy` means none, never "not read": capture must fail
  on a refused call. Any other value without a known AuthType is an input error
  that names the function or alias, and so is an unreadable policy.

`Access` in `snap.URLs` is not in the observation. It is what the resource-based
policy says about callers without credentials when AuthType is `NONE`:

- `open`: everyone has both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction`.
- `not open`: surely not. Lambda answers 403, although AuthType is `NONE`.
- `not certain`: the snapshot can't tell. Examples: only `lambda:InvokeFunctionUrl`
  is granted (AWS requires both for URLs made since October 2025, and doesn't say
  if older ones work without the second), or a `Condition` that may or may not be
  met. For the URL of an alias, what the function's own policy says is never more
  than this.

With AuthType `AWS_IAM`, `Access` says who would get in if `NONE` came back.

`compute.kind` makes Stave run its other Lambda controls too. They lack their
fields, so they are undecided, and `CTL.LAMBDA.INCOMPLETE.001` is reported for every
function. `go test -v` in `lambda/stavetest` lists them.

Not covered: an organization's own policies (SCPs and RCPs), which can also stop a
caller.

## rds

Reads RDS database instances from SQLite (`rds_db_instance`, `vpc_security_group`,
`_snapshot_meta`) and writes one `aws_rds_instance` asset for each.
`rds/transform.sql` reads the rows, `rds/rules.go` the inbound rules.

```go
snap, err := rds.Transform(ctx, db, rds.Options{}) // db: *sql.DB on the snapshot
r, err := snap.Reader()                            // obs.v0.1 JSON, for stave.Apply
d := snap.Database(instanceARN)                    // engine, cluster, port, what the inbound rules say
```

```json
{"database":{"kind":"rds_instance","access":{"publicly_accessible":true},"encryption":{"storage_encrypted":false}}}
```

A missing or unknown value is an input error that names the instance or the group.
So is a group whose rules are NULL: a group without rules has the list `[]`.

`storage_encrypted` is left out, so that Stave calls it undecided, if RDS says
`false` for an Aurora instance. An Aurora cluster that is encrypted with a key that
AWS owns, the default of new clusters, shows `false` too. `MaybeAWSOwnedKey` in
`snap.Database` is then true. Only `StorageEncryptionType` tells the two apart, and
Steampipe doesn't have it. `true` stays `true`. Stave also reports
`CTL.RDS.INCOMPLETE.001`, a low finding that says that this field is missing.

`publicly_accessible` alone doesn't mean that anyone can connect: the security
groups decide that. `Inbound` in `snap.Database` is what the inbound rules of all
its groups together say about the port of the database. It is not in the
observation:

- `anyone`: a rule for `0.0.0.0/0` or `::/0`.
- `some public`: a rule for a range that has public addresses. A VPC that uses
  public addresses inside counts too.
- `not certain`: a prefix list, a group that isn't in the snapshot, or a rule for
  some ports when the port isn't known.
- `no public`: only private ranges or other security groups, or no rule.

The first of these that is true wins. `Rules` has the group, the rule and its own
answer for each rule that counts, so a doubt stays visible beside a wider answer.

**Even `anyone` doesn't prove that the database can be reached.** That also takes
public subnets, whose route tables lead to an internet gateway, and network ACLs
that allow it. The snapshot has none of these. See
[Working with a DB instance in a VPC](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html).

What to know about the source, Steampipe v1.38.2:

- A refused call makes the query fail. It never returns an empty column. The columns
  above need `ec2:DescribeSecurityGroups`, `rds:DescribeDBInstances` and, although
  nothing here uses its answer, `rds:DescribeOrderableDBInstanceOptions`.
- Steampipe writes `false` if AWS returns no value for `PubliclyAccessible` or
  `StorageEncrypted`, so the snapshot can't show that one was missing.
- The RDS API also returns Neptune and DocumentDB instances. Steampipe leaves them
  out of `aws_rds_db_instance`, and here one is an input error, because it isn't an
  RDS database.
- Steampipe also leaves out Db2 and RDS Custom for Oracle without a message, so these
  databases are never judged.
- The local emulator shows each database at `127.0.0.1` with a port of its own. Only
  an endpoint at `amazonaws.com` has the real port, so there the port is not known.

Not covered:

- Route tables, subnets and network ACLs: they are not read, see above.
- Many ranges that cover the internet only together, such as `0.0.0.0/1` and
  `128.0.0.0/1`: they are `some public`.

`database.kind` makes Stave run its other RDS controls too. They lack their fields,
so they are undecided. `go test -v` in `rds/stavetest` lists them.

## vpc

Reads security groups from SQLite (`vpc_security_group`, `vpc`,
`vpc_peering_connection`, `vpc_route_table`, `_snapshot_meta`) and writes one
`aws_ec2_security_group` asset for each. `vpc/transform.sql` reads the groups,
`vpc/addresses.sql` the VPCs and their peerings, and `vpc/rules.go` tells whose
range a rule lets in.

```go
snap, err := vpc.Transform(ctx, db, vpc.Options{}) // db: *sql.DB on the snapshot
r, err := snap.Reader()                            // obs.v0.1 JSON, for stave.Apply
g := snap.Group(groupARN)                          // each rule that opens SSH, and whose range it is
```

```json
{"network":{"kind":"security_group","security_group":{"ssh_from_internal_cidr":true}}}
```

`ssh_from_internal_cidr`: an inbound rule lets private addresses in on port 22: its
range has at least one address of `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`.
So `0.0.0.0/0` counts too. A rule for all protocols, or for a range of ports that has
22, counts. A security group as the source doesn't. The field is left out, so that Stave calls it undecided, if no rule
does that but one lets in a prefix list: the snapshot doesn't have its ranges.
`PrefixLists` in `snap.Group` names it.

`SSH` in `snap.Group` has each of these rules with its group, protocol, ports, range
and description, how far it reaches and whose range it is. None of that is in the
observation:

- `Owners`: the group's own VPC, and each VPC that is connected to it. Connected
  means an active peering and a route in each direction, in a route table that a
  subnet uses or that is the main one. Without the way back no connection opens.
- `Unsure`: VPCs with an active peering where a route can't be read. Examples: a VPC
  of another account, whose route tables aren't in the snapshot, or a route to a
  prefix list.
- `Public`: the range has public addresses too, such as `172.0.0.0/8`.
- `Everyone`: it is `0.0.0.0/0`, the whole internet.
- `Unknown`: a part of the range, or all of it, belongs to none of `Owners`. So
  `10.0.0.0/8` can have two owners and still be `Unknown`.

**No finding doesn't mean that a group is fine.** `IPv6` in `snap.Group` has the rules
that open port 22 to an IPv6 range, such as `::/0`. They don't set the field, because
the control is about private IPv4 ranges. A caller must show them. Their owners are
always `Unknown`: the IPv6 ranges of VPCs aren't read.

A missing or unknown value is an input error that names the group, VPC, peering or
route table. So is a group whose rules are NULL: a group without rules has the list
`[]`. An empty table means that there are none.

Not covered:

- IPv4 ranges without an address of those three, such as `203.0.113.0/24` or
  `100.64.0.0/10`: the field is `false`, and the rule isn't listed.
- Transit gateways, VPNs and Direct Connect: a range behind them is `Unknown`.
- Network ACLs, and whether anything uses the group.
- A group that is associated with more VPCs than its own.
- A more specific route that leads elsewhere, and a main route table that no subnet
  uses. Both can make a VPC an owner that isn't connected.

`network.kind` makes Stave run its other security group controls too. They lack their
fields, so they are undecided. `go test -v` in `vpc/stavetest` lists them.

## Build and test

Standard library only; the caller picks the SQLite driver (the app uses cgo
`mattn/go-sqlite3`, these tests use pure-Go `modernc.org/sqlite`).
`go test ./...` needs no emulator and checks that every package imports only
the standard library and this module.

`ec2/stavetest`, `iam/stavetest`, `lambda/stavetest`, `rds/stavetest`, `s3/stavetest`
and `vpc/stavetest` run the output through Stave. Each is its own module, so that this one never lists Stave, and needs its
own command:
`cd ec2/stavetest && go test ./...`. CI runs all of them.

The privesc app uses this module through a
`replace github.com/sufield/transform => <path to this checkout>` line in its
`go.mod`.

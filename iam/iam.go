package iam

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sufield/transform"
	"github.com/sufield/transform/internal/policydoc"
)

// Options tunes Transform. The zero value uses the embedded path catalog.
type Options struct {
	Paths       []Path // nil: Paths()
	ToolVersion string // the transform build, written as generated_by.tool_version; empty omits it
	CollectedBy string // ARN of the credentials that collected the snapshot, written as generated_by.collected_by; empty omits it
	steps       int    // for tests; 0: maxSteps
}

// Grant is why one escalation field is open: the statement that allows the
// action, the resources it reaches, and condition keys the snapshot cannot
// settle (the finding is kept; a gap never reads as safe). Its JSON is what
// obs.v0.1 carries as granted_by; StatementIndex and Match are not in it.
type Grant struct {
	Policy              string   `json:"policy"`
	Statement           string   `json:"statement"`
	Action              string   `json:"action"`
	Targets             []string `json:"targets,omitempty"`
	Latent              string   `json:"latent,omitempty"` // instead of Targets: covers every resource of a type, none exists yet, or one that the principal can create; or the path was not worked out fully
	UndecidedConditions []string `json:"undecided_conditions,omitempty"`
	StatementIndex      int      `json:"-"` // the statement's position in the policy, from 0: two statements can share a Sid
	Match               string   `json:"-"` // how the statement covers the action: "named", "wildcard" or "not_action"; see Statement.Allows
	reach               bool     // a grant of the path's first action, the one that must reach a target
}

// ControlGrant is a Grant with the asset and Stave control it explains.
type ControlGrant struct {
	AssetID string
	Control string
	Grant
}

// Snapshot is the transformed observation.
type Snapshot struct {
	CapturedAt  string
	AccountID   string
	ToolVersion string
	CollectedBy string
	paths       []Path // Options.Paths; nil: Paths()
	source      string // Meta.Source
	assets      []transform.Asset
	evidence    map[string]map[string][]Grant // asset ID -> field -> grants
	admins      map[string]bool
	documents   map[string]string // Grant.Policy -> the policy, decoded
	left        int               // of the steps that the search may take
}

// principal is one user, role or group with everything SQL joined to it: the
// tables are combined in the database, never in Go.
type principal struct {
	arn, name, kind string
	policies        []policy  // own and, for users, their groups' policies
	boundary        *document // permissions boundary, nil without one
	boundaryARN     string
	groups          []string // groups a user belongs to
	// every version of a customer-managed boundary, nil when the snapshot has none
	boundaryVersions []policyVersion
	// own customer-managed policies, attached directly or through a group,
	// each with every version (nil when the snapshot has none)
	ownPolicies map[string][]policyVersion
}

// roleRow is one role with its trust policy.
type roleRow struct {
	arn   string
	trust document
}

// account is what target resolvers need beyond the principal itself.
type account struct {
	users, roles, groups []string
	roleTrust            []roleRow
	trustedBy            map[string][]string // service principal, without China's .cn -> roles whose trust allows it
	now                  clock               // capture time: decides date conditions
	id                   string
	principals           map[string]principal // users, roles and groups by ARN
	assumes              map[string][]string  // see canAssume
	blocked              map[string][]roleRow // see blockedRoles
	taken                map[string]took      // see takes
	arnOf                string               // the start of its users', roles' and groups' ARNs
	inUse                map[string]string    // who has each name now: see nameKey
	admins               map[string]bool      // see isAdmin
	paths                []Path               // the embedded catalog
	trustNames           map[string][]roleRow // who -> the roles whose trust policy names them
}

// resolvers say which existing resources the path's first action must reach.
// A path whose target has no resolver yet is skipped, not reported safe.
var resolvers = map[string]func(a *account, p principal, path Path) []string{
	"user": func(a *account, _ principal, _ Path) []string { return a.users },
	// Users other than the caller: the lateral paths (iam-015, iam-018).
	"other_user": func(a *account, p principal, _ Path) []string {
		return slices.DeleteFunc(slices.Clone(a.users), func(u string) bool { return u == p.arn })
	},
	// Roles that the account may change.
	"role": func(a *account, _ principal, _ Path) []string {
		return slices.DeleteFunc(slices.Clone(a.roles), protected)
	},
	"group": func(a *account, _ principal, _ Path) []string { return a.groups },
	// Resources of another service are not in the snapshot: always latent.
	"service_resource": func(*account, principal, Path) []string { return nil },
	// Roles the path's service may assume, so passing one runs code as it.
	"service_role": func(a *account, _ principal, path Path) []string { return a.trustedBy[path.Service] },
	"own_user": func(_ *account, p principal, _ Path) []string {
		if p.kind != "user" {
			return nil
		}
		return []string{p.arn}
	},
	"own_group": func(_ *account, p principal, _ Path) []string { return p.groups },
	// Own customer policies with a non-default version that could give more
	// access than the default (privesc2): SetDefaultPolicyVersion switches to it.
	"own_policy_versions": func(_ *account, p principal, _ Path) []string {
		var out []string
		for _, arn := range ownPolicies(p) {
			if hasBroaderVersion(p, p.ownPolicies[arn]) {
				out = append(out, arn)
			}
		}
		return out
	},
	// Customer-managed policies attached to the principal, directly or through
	// its groups: AWS-managed policies cannot get new versions.
	"own_policy": func(_ *account, p principal, _ Path) []string { return ownPolicies(p) },
}

// protected reports whether AWS refuses each change of a role by the account
// itself. Those are service-linked roles
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachRolePolicy.html, UnmodifiableEntity)
// and the roles of IAM Identity Center
// (https://repost.aws/knowledge-center/identity-center-aws-reserved-sso, "protected role"; their path:
// https://docs.aws.amazon.com/singlesignon/latest/userguide/referencingpermissionsets.html).
func protected(arn string) bool {
	_, name, _ := strings.Cut(arn, ":role/")
	return strings.HasPrefix(name, "aws-service-role/") || strings.HasPrefix(name, "aws-reserved/sso.amazonaws.com/")
}

// ownPolicies lists the principal's own customer-managed policies, sorted.
func ownPolicies(p principal) []string {
	out := make([]string, 0, len(p.ownPolicies))
	for arn := range p.ownPolicies {
		out = append(out, arn)
	}
	sort.Strings(out)
	return out
}

// latentTypes are the "any resource of a type" targets. When none of that
// type exists, a grant whose Resource covers the whole type stays open as a
// latent capability: it applies to the first one created. Only paths that add
// permissions themselves have it: for one that compares, no target gives more.
var latentTypes = map[string]string{"user": "user", "other_user": "user", "role": "role"}

// Transform reads the snapshot tables and decides each principal's escalation paths.
func Transform(ctx context.Context, db *sql.DB, opt Options) (*Snapshot, error) {
	meta, err := CheckSchema(ctx, db)
	if err != nil {
		return nil, err
	}
	catalog, err := Paths()
	if err != nil {
		return nil, fmt.Errorf("path catalog: %w", err)
	}
	paths := opt.Paths
	if paths == nil {
		paths = catalog
	}
	var bad transform.Violations
	principals, err := loadPrincipals(ctx, db, meta.Source, &bad)
	if err != nil {
		return nil, err
	}
	acct, err := loadAccount(ctx, db, principals, &bad)
	if err != nil {
		return nil, err
	}
	if err := bad.Err("input", inputContract); err != nil {
		return nil, err // every bad row, not only the first
	}
	if acct.now.Time, err = time.Parse(time.RFC3339, meta.CapturedAt); err != nil {
		return nil, fmt.Errorf("captured_at: %w", err)
	}
	acct.id, acct.paths = meta.AccountID, catalog
	if len(principals) > 0 {
		acct.arnOf = partition(principals[0].arn) + "iam::" + acct.id + ":"
	}
	snap := &Snapshot{CapturedAt: meta.CapturedAt, AccountID: meta.AccountID, ToolVersion: opt.ToolVersion, CollectedBy: opt.CollectedBy, paths: opt.Paths, source: meta.Source,
		evidence: map[string]map[string][]Grant{}, admins: map[string]bool{}, documents: map[string]string{}}
	for _, r := range acct.roleTrust {
		if r.trust.Text != "" { // no trust policy: nothing to return
			snap.documents["trust:"+r.arn] = r.trust.Text
		}
	}
	for _, p := range principals {
		acct.admins[p.arn] = isAdmin(p, acct.now)
	}
	fields := 3 // its own states, also for surely, and together
	for _, path := range paths {
		fields += 4 // where it is open, and what it reaches, also for surely
		if path.Also != nil && path.Also.Field != "" {
			fields += 4
		}
	}
	left := (len(acct.users) + len(acct.roles)) * fields
	acct.bound(opt.steps, left)
	surely := acct.surely()
	for _, p := range principals {
		if p.kind == "group" {
			continue // a target, never an asset
		}
		acct.now.searches = left
		left -= fields
		esc := map[string]any{}
		snap.admins[p.arn] = acct.admins[p.arn]
		closed := unlimited(p, acct.now) // nothing to escalate to: every path is closed
		for _, pol := range p.policies {
			snap.documents[pol.Source] = pol.Doc.Text
		}
		reaches := map[string]outcome{}        // by field
		opened := map[string][]func() string{} // by field: see surely
		var own []ownState
		whole := true // own has all of them
		if !closed {
			if whole = acct.within(func() { own = acct.ownStates(p, true) }); !whole {
				own = acct.ownStates(p, false)
			}
		}
		set := func(field, target string, path Path, extra []string) error {
			if resolvers[target] == nil && target != "trusting_role" {
				// never omit a path: Stave would report the field as missing data
				// (indeterminate), so the gap must surface here instead
				return outputError("%s: path %s (%s): no resolver for target %q", p.arn, path.PathfindingID, field, target)
			}
			var grants []Grant
			var delta []string
			var to outcome
			if !closed {
				grants, delta, to = acct.open(p, own, whole, target, path)
				opened[field] = append(opened[field], func() string { return surely.storedData(p, target, path, targetSet(grants)) })
			}
			f := map[string]any{"present": len(grants) > 0}
			if before := snap.evidence[p.arn][field]; len(before) > 0 {
				// two paths share a field (lambda-001, lambda-002) and an earlier one is open
				if len(grants) == 0 {
					return nil
				}
				grants = joinGrants(before, grants)
				f = esc[field].(map[string]any) // with the extra fields of the earlier path
			}
			if len(grants) > 0 {
				f["granted_by"] = grants
				old := reaches[field]
				reaches[field] = outcome{level: max(old.level, to.level), changes: old.changes || to.changes}
				before, _ := f["permission_delta"].([]string)
				if delta = union(before, delta); len(delta) > 0 {
					f["permission_delta"] = delta
				}
				for _, name := range extra {
					f[name] = extraField(name, target, grants)
				}
				if snap.evidence[p.arn] == nil {
					snap.evidence[p.arn] = map[string][]Grant{}
				}
				snap.evidence[p.arn][field] = grants
			}
			esc[field] = f
			return nil
		}
		for _, path := range paths {
			var extra []string
			if path.Also != nil && path.Also.Field == "" {
				extra = path.Also.Fields
			}
			if err := set(path.Field, path.Target, path, extra); err != nil {
				return nil, err
			}
			if path.Also != nil && path.Also.Field != "" {
				if err := set(path.Also.Field, path.Also.Target, path, path.Also.Fields); err != nil {
					return nil, err
				}
			}
		}
		acct.together(own, reaches)
		for _, field := range slices.Sorted(maps.Keys(reaches)) { // sorted: the steps that are left decide
			to := reaches[field]
			f := esc[field].(map[string]any)
			f["reaches"] = to.level.String()
			if to.level != unknown {
				continue
			}
			for _, data := range opened[field] {
				if sure := data(); sure != "" {
					f["stored_data"] = sure
					break
				}
			}
		}
		snap.assets = append(snap.assets, transform.Asset{
			ID: p.arn, Type: "aws_iam_" + p.kind, Vendor: "aws",
			Properties: map[string]any{"identity": map[string]any{
				"kind":       p.kind,
				"escalation": esc,
				"policies":   policyLists(p, adminAccessOf(p, acct.now)),
			}},
		})
	}
	snap.left = acct.now.left
	return snap, nil
}

// joinGrants returns the grants of a and then of b, each once.
func joinGrants(a, b []Grant) []Grant {
	var out []Grant
	for _, g := range slices.Concat(a, b) {
		if !slices.ContainsFunc(out, func(o Grant) bool { return reflect.DeepEqual(o, g) }) {
			out = append(out, g)
		}
	}
	return out
}

// extraField computes a property a NOCONDITION control reads beside present.
func extraField(name, target string, grants []Grant) any {
	switch name {
	case "has_policy_arn_condition":
		// true only if every grant of the first action is limited by iam:PolicyARN
		for _, g := range grants {
			if !g.reach {
				continue // grants of later actions are not limited by iam:PolicyARN
			}
			limited := false
			for _, k := range g.UndecidedConditions {
				if strings.HasSuffix(strings.ToLower(k), ":iam:policyarn") {
					limited = true
				}
			}
			if !limited {
				return false
			}
		}
		return true
	case "resource_scope":
		switch target {
		case "own_group":
			return "belonging_group"
		case "own_user":
			return "self"
		}
		return "non_belonging" // the spelling Stave's control and fixtures use
	}
	return nil
}

// partition returns the start of an ARN up to its service: "arn:aws:",
// "arn:aws-us-gov:" or "arn:aws-cn:".
func partition(arn string) string {
	return arn[:strings.Index(arn, ":iam:")+1]
}

// assumeRole returns the roles p can assume, by AWS's rules for a caller in
// the same account:
//   - a trust policy naming p's ARN is enough on its own (Policy "trust:<role>");
//   - one naming the account (:root, the bare account ID) or "*" also needs
//     an identity Allow for sts:AssumeRole on the role;
//   - an explicit Deny in the trust policy, p's policies or p's boundary
//     always blocks;
//   - a boundary that omits sts:AssumeRole blocks a role named by ARN but
//     not a user named by ARN (AWS's rule); it always limits identity grants.
func assumeRole(p principal, a *account) []Grant {
	const action = "sts:AssumeRole"
	root := partition(p.arn) + "iam::" + a.id + ":root"
	var out []Grant
	for _, r := range a.roleTrust {
		role, trust := r.arn, r.trust
		if role == p.arn {
			continue
		}
		var named, viaAccount []Grant
		deny := false
		a.now.spend(1)
		for i, st := range trust.Statement {
			a.now.spend(weight(st))
			match, ok := st.Allows(action)
			if !ok {
				continue
			}
			ok, undecided := applies(st, a.now)
			if !ok || a.now.strict && len(undecided) > 0 && st.Effect == effectAllow {
				continue
			}
			for _, who := range st.Principal.AWS {
				self := who == p.arn
				account := who == root || who == a.id || who == "*"
				if st.Effect == effectDeny && (self || account) && (len(undecided) == 0 || a.now.strict) {
					deny = true
				}
				if st.Effect != effectAllow {
					continue
				}
				g := Grant{Policy: "trust:" + role, Statement: policydoc.StatementID(st, i), StatementIndex: i, Match: match, Action: action, Targets: []string{role}, UndecidedConditions: undecided, reach: true}
				if self {
					named = append(named, g)
				} else if account {
					viaAccount = append(viaAccount, g)
				}
			}
		}
		if named == nil && viaAccount == nil {
			continue
		}
		blocked, denyUndecided := denied(p, action, role, a.now)
		deny = deny || blocked
		var identity []Grant
		for _, pol := range p.policies {
			for i, st := range pol.Doc.Statement {
				if st.Effect != effectAllow {
					continue
				}
				a.now.spend(weight(st))
				match, ok := st.Allows(action)
				if !ok {
					continue
				}
				ok, variables := reach(st, p, role)
				if !ok {
					continue
				}
				if ok, und := applies(st, a.now); ok && !(a.now.strict && len(und)+len(variables) > 0) {
					identity = append(identity, Grant{Policy: pol.Source, Statement: policydoc.StatementID(st, i), StatementIndex: i, Match: match, Action: action, Targets: []string{role}, UndecidedConditions: slices.Concat(und, variables, denyUndecided), reach: true})
				}
			}
		}
		inBoundary := boundaryAllows(p, action, role, a.now)
		switch {
		case deny:
		case len(named) > 0 && (p.kind == "user" || inBoundary):
			for i := range named {
				named[i].UndecidedConditions = slices.Concat(named[i].UndecidedConditions, denyUndecided)
			}
			out = append(out, named...)
		case len(viaAccount) > 0 && len(identity) > 0 && inBoundary:
			out = append(out, append(viaAccount, identity...)...)
		}
	}
	return out
}

// latentCheck returns, for a target, how to tell that a statement reaching no
// existing resource still covers resources of that type, and what to call it.
// nil means the target has no latent form (own_user, own_group, own_policy, group, service_role).
// probe stands for "a resource of that type" when checking Deny and boundary.
func latentCheck(accountID, target string, path Path, p principal) (check func(statement) (string, []string), probe string) {
	if target == "service_resource" {
		prefix := strings.Replace(path.ResourcePrefix, "arn:aws:", partition(p.arn), 1)
		msg := "can reach existing " + path.ResourceKind + " (" + prefix + "*); the snapshot is IAM only, so whether one exists is unknown"
		probe = prefix + "\x00any"
		return func(s statement) (string, []string) {
			ok, undecided := covers(s, p, func(pattern string) bool {
				if len(s.NotResource) > 0 {
					// shortcut: open unless a NotResource pattern excludes the whole type;
					// exact NotResource arithmetic on service ARNs needs captured resources.
					return glob(pattern, probe)
				}
				return couldReachType(pattern, prefix)
			})
			if !ok {
				return "", nil
			}
			return msg, undecided
		}, probe
	}
	typ, ok := latentTypes[target]
	if !ok {
		return nil, ""
	}
	probe = partition(p.arn) + "iam::" + accountID + ":" + typ + "/\x00any" // an ARN no real resource has
	msg := "covers every " + typ + "; none exists in the snapshot"
	if target == "other_user" {
		msg = "covers every user; none but the caller exists in the snapshot"
	}
	return func(s statement) (string, []string) {
		ok, undecided := reach(s, p, probe)
		if !ok {
			return "", nil
		}
		return msg, undecided
	}, probe
}

// couldReachType reports whether a Resource pattern can match some ARN that
// starts with prefix: it agrees with prefix up to the end of prefix or up to
// a * in the pattern.
func couldReachType(pattern, prefix string) bool {
	for i := 0; i < len(prefix); i++ {
		if i >= len(pattern) {
			return false
		}
		if pattern[i] == '*' {
			return true
		}
		if pattern[i] != '?' && pattern[i] != prefix[i] {
			return false
		}
	}
	return true
}

// evaluate returns the grants that open a path for p: every action must be
// allowed, and the first action must reach at least one candidate. A grant
// counts only where no explicit Deny blocks it and p's boundary allows it;
// a decidable condition that cannot hold drops the statement. With no
// candidates, a statement that latent says covers the whole target type
// makes a grant marked latent (Deny and boundary checked against probe).
//
// With sameTarget, every action must reach the same resource: each action's
// candidates are the ones the previous action reached (iam-015: attach a
// policy to a user and create that user's access key).
func evaluate(p principal, actions []string, candidates []string, latent func(statement) (string, []string), probe string, sameTarget bool, now clock) []Grant {
	const anyResource = "\x00any" // only a "*"-like pattern reaches it
	var out []Grant
	for ai, action := range actions {
		var g []Grant
		for _, pol := range p.policies {
			for i, s := range pol.Doc.Statement {
				if s.Effect != effectAllow {
					continue
				}
				now.spend(weight(s))
				match, ok := s.Allows(action)
				if !ok {
					continue
				}
				ok, undecided := applies(s, now)
				if !ok {
					continue
				}
				grant := Grant{Policy: pol.Source, Statement: policydoc.StatementID(s, i), StatementIndex: i, Match: match, Action: action}
				if match == "not_action" {
					grant.Action += " (NotAction)" // in obs.v0.1 since before Match; assumeRole's grants never had it
				}
				keep := func(resource string) bool {
					ok, und := permitted(p, action, resource, now)
					undecided = append(undecided, und...)
					return ok
				}
				if ai == 0 || sameTarget {
					grant.reach = ai == 0
					now.spend(len(candidates) * (1 + len(s.Resource) + len(s.NotResource)))
					for _, t := range candidates {
						if ok, variables := reach(s, p, t); ok && keep(t) {
							grant.Targets = append(grant.Targets, t)
							undecided = append(undecided, variables...)
						}
					}
					if len(grant.Targets) == 0 {
						if len(candidates) > 0 || latent == nil {
							continue
						}
						var variables []string
						if grant.Latent, variables = latent(s); grant.Latent == "" || !keep(probe) {
							continue
						}
						undecided = append(undecided, variables...)
					}
				} else {
					// which resource it reaches is not checked, only that there can be one
					ok, variables := covers(s, p, func(pattern string) bool {
						return len(s.NotResource) == 0 || glob(pattern, anyResource)
					})
					if !ok || !keep(anyResource) {
						continue
					}
					undecided = append(undecided, variables...)
				}
				if now.strict && len(undecided) > 0 {
					continue
				}
				slices.Sort(undecided)
				grant.UndecidedConditions = slices.Compact(undecided)
				g = append(g, grant)
			}
		}
		if len(g) == 0 {
			return nil
		}
		out = append(out, g...)
		if sameTarget {
			candidates = targetSet(g)
		}
	}
	if sameTarget && len(candidates) > 0 {
		// keep only the resources every action reached
		final := map[string]bool{}
		for _, c := range candidates {
			final[c] = true
		}
		kept := out[:0]
		for _, g := range out {
			if g.Latent != "" {
				continue // a concrete target exists
			}
			g.Targets = slices.DeleteFunc(g.Targets, func(t string) bool { return !final[t] })
			if len(g.Targets) > 0 {
				kept = append(kept, g)
			}
		}
		out = kept
	}
	return out
}

// targetSet is the sorted union of the grants' targets.
func targetSet(gs []Grant) []string {
	var out []string
	for _, g := range gs {
		out = append(out, g.Targets...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// reach reports whether statement s applies to resource for p, through
// Resource or NotResource, and the variables that leave it undecided.
func reach(s statement, p principal, resource string) (bool, []string) {
	resource = policydoc.Plain.Replace(resource)
	return covers(s, p, func(pattern string) bool { return glob(pattern, resource) })
}

// covers is reach for the resources that matches tests a pattern against.
// Where a variable's value decides, the answer is yes and undecided has it:
// "Resource:${aws:PrincipalTag/team}".
func covers(s statement, p principal, matches func(pattern string) bool) (ok bool, undecided []string) {
	pats, not := s.Resource, len(s.NotResource) > 0
	if not {
		pats = s.NotResource
	}
	for _, pat := range pats {
		read, unknown, ok := readVariables(s, p, pat)
		if !ok || !matches(read) {
			continue
		}
		if len(unknown) == 0 {
			return !not, nil
		}
		undecided = append(undecided, unknown...)
	}
	slices.Sort(undecided)
	return not || len(undecided) > 0, slices.Compact(undecided)
}

// SQL for the joins. json_each of JSON null yields one NULL row, hence the
// type filters. A NULL document means an attached policy missing from the
// snapshot.
const principalsSQL = `
SELECT arn, name, 'user' FROM iam_user
UNION ALL
SELECT arn, name, 'role' FROM iam_role
UNION ALL
SELECT arn, name, 'group' FROM iam_group
ORDER BY 1`

const policiesSQL = `
SELECT p.arn, 'inline:' || p.arn || ':' || json_extract(i.value, '$.PolicyName'), json_extract(i.value, '$.PolicyDocument'), json_extract(i.value, '$.PolicyName'), 'inline_policies', ''
  FROM iam_user p, json_each(p.inline_policies) i WHERE i.type = 'object'
UNION ALL
SELECT p.arn, a.value, pol.policy, a.value, 'attached_policies', ''
  FROM iam_user p, json_each(p.attached_policy_arns) a LEFT JOIN iam_policy pol ON pol.arn = a.value WHERE a.type = 'text'
UNION ALL
SELECT p.arn, 'inline:' || p.arn || ':' || json_extract(i.value, '$.PolicyName'), json_extract(i.value, '$.PolicyDocument'), json_extract(i.value, '$.PolicyName'), 'inline_policies', ''
  FROM iam_role p, json_each(p.inline_policies) i WHERE i.type = 'object'
UNION ALL
SELECT p.arn, a.value, pol.policy, a.value, 'attached_policies', ''
  FROM iam_role p, json_each(p.attached_policy_arns) a LEFT JOIN iam_policy pol ON pol.arn = a.value WHERE a.type = 'text'
UNION ALL
SELECT u.arn, 'inline:' || gr.arn || ':' || json_extract(i.value, '$.PolicyName'), json_extract(i.value, '$.PolicyDocument'), json_extract(i.value, '$.PolicyName'), 'group_policies', gr.arn
  FROM iam_user u, json_each(u.groups) g
  JOIN iam_group gr ON gr.arn = json_extract(g.value, '$.Arn'), json_each(gr.inline_policies) i
 WHERE g.type = 'object' AND i.type = 'object'
UNION ALL
SELECT u.arn, a.value, pol.policy, pol.name, 'group_policies', gr.arn
  FROM iam_user u, json_each(u.groups) g
  JOIN iam_group gr ON gr.arn = json_extract(g.value, '$.Arn'), json_each(gr.attached_policy_arns) a
  LEFT JOIN iam_policy pol ON pol.arn = a.value
 WHERE g.type = 'object' AND a.type = 'text'
UNION ALL
SELECT gr.arn, 'inline:' || gr.arn || ':' || json_extract(i.value, '$.PolicyName'), json_extract(i.value, '$.PolicyDocument'), json_extract(i.value, '$.PolicyName'), 'inline_policies', ''
  FROM iam_group gr, json_each(gr.inline_policies) i WHERE i.type = 'object'
UNION ALL
SELECT gr.arn, a.value, pol.policy, a.value, 'attached_policies', ''
  FROM iam_group gr, json_each(gr.attached_policy_arns) a LEFT JOIN iam_policy pol ON pol.arn = a.value WHERE a.type = 'text'`

// missingGroupsSQL lists memberships of a group the snapshot lacks: the
// joins above would drop its policies without a word.
const missingGroupsSQL = `
SELECT u.arn, json_extract(g.value, '$.Arn') AS grp
  FROM iam_user u, json_each(u.groups) g
 WHERE g.type = 'object' AND NOT EXISTS (SELECT 1 FROM iam_group gr WHERE gr.arn = json_extract(g.value, '$.Arn'))
 ORDER BY 1, 2`

// maxOnePage is IAM's default page size. Steampipe reads only the first
// page of the lists in cutListsSQL, so one this long may have been cut.
// GetAccountAuthorizationDetails (SourceGAAD) returns them whole.
const maxOnePage = 100

const cutListsSQL = `
SELECT arn, 'groups', json_array_length(groups) FROM iam_user
UNION ALL SELECT arn, 'inline_policies', json_array_length(inline_policies) FROM iam_user
UNION ALL SELECT arn, 'inline_policies', json_array_length(inline_policies) FROM iam_group
UNION ALL SELECT arn, 'attached_policy_arns', json_array_length(attached_policy_arns) FROM iam_user
UNION ALL SELECT arn, 'attached_policy_arns', json_array_length(attached_policy_arns) FROM iam_group
 ORDER BY 1, 2`

// boundarySQL joins each principal to its permissions boundary document.
const boundarySQL = `
SELECT p.arn, p.permissions_boundary_arn, pol.policy
  FROM (SELECT arn, permissions_boundary_arn FROM iam_user
        UNION ALL SELECT arn, permissions_boundary_arn FROM iam_role) p
  LEFT JOIN iam_policy pol ON pol.arn = p.permissions_boundary_arn
 WHERE coalesce(p.permissions_boundary_arn, '') <> ''`

// boundaryVersionsSQL joins each principal to every version of its boundary.
const boundaryVersionsSQL = `
SELECT p.arn, v.version_id, v.is_default, v.document
  FROM (SELECT arn, permissions_boundary_arn FROM iam_user
        UNION ALL SELECT arn, permissions_boundary_arn FROM iam_role) p
  JOIN iam_policy_version v ON v.policy_arn = p.permissions_boundary_arn
 ORDER BY 1, 2`

const membershipSQL = `
SELECT u.arn, json_extract(g.value, '$.Arn')
  FROM iam_user u, json_each(u.groups) g WHERE g.type = 'object'
 ORDER BY 1, 2`

// ownPoliciesSQL joins each principal or group to its customer-managed policies,
// attached directly or through a group, and each of those to every version
// (version columns NULL when the snapshot has none). AWS-managed policies
// cannot get new versions, so they are left out.
const ownPoliciesSQL = `
WITH attached(principal, policy_arn) AS (
  SELECT p.arn, a.value FROM iam_user p, json_each(p.attached_policy_arns) a WHERE a.type = 'text'
  UNION
  SELECT p.arn, a.value FROM iam_role p, json_each(p.attached_policy_arns) a WHERE a.type = 'text'
  UNION
  SELECT p.arn, a.value FROM iam_group p, json_each(p.attached_policy_arns) a WHERE a.type = 'text'
  UNION
  SELECT u.arn, a.value
    FROM iam_user u, json_each(u.groups) g
    JOIN iam_group gr ON gr.arn = json_extract(g.value, '$.Arn'), json_each(gr.attached_policy_arns) a
   WHERE g.type = 'object' AND a.type = 'text')
SELECT at.principal, at.policy_arn, v.version_id, v.is_default, v.document
  FROM attached at
  JOIN iam_policy pol ON pol.arn = at.policy_arn
  LEFT JOIN iam_policy_version v ON v.policy_arn = at.policy_arn
 WHERE at.policy_arn NOT LIKE 'arn:%:iam::aws:%'
 ORDER BY 1, 2, 3`

// versionsSQL lists every policy version, so a bad document is reported
// even when no principal holds the policy.
const versionsSQL = `SELECT policy_arn, version_id, document FROM iam_policy_version ORDER BY policy_arn, version_id`

// noDefaultVersionSQL lists customer policies whose versions name no default.
const noDefaultVersionSQL = `SELECT policy_arn FROM iam_policy_version GROUP BY policy_arn HAVING sum(is_default = 1) = 0 ORDER BY policy_arn`

const trustSQL = `SELECT arn, assume_role_policy FROM iam_role ORDER BY arn`

// loadPrincipals reads every user, role and group with the rows SQL joins to it.
// A bad row is added to bad and loading goes on, so every fault is found.
func loadPrincipals(ctx context.Context, db *sql.DB, source string, bad *transform.Violations) ([]principal, error) {
	var out []principal
	index := map[string]int{}
	err := query(ctx, db, principalsSQL, func(cols []sql.NullString) error {
		index[cols[0].String] = len(out)
		out = append(out, principal{arn: cols[0].String, name: cols[1].String, kind: cols[2].String})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = query(ctx, db, policiesSQL, func(cols []sql.NullString) error {
		owner, source, doc := cols[0].String, cols[1].String, cols[2]
		ofGroup := cols[4].String == "group_policies" // the group's own row reports a fault, once
		if !doc.Valid {
			if !ofGroup {
				bad.Add(codePolicyNotInInput, "%s: policy %s not in snapshot", owner, source)
			}
			return nil
		}
		d, faults := parseDocument(owner+" policy "+source, doc.String, false)
		if faults != nil {
			if !ofGroup {
				*bad = append(*bad, faults...)
			}
			return nil
		}
		p := &out[index[owner]]
		p.policies = append(p.policies, policy{Source: source, Doc: d, id: cols[3].String, list: cols[4].String, group: cols[5].String})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = query(ctx, db, missingGroupsSQL, func(c []sql.NullString) error {
		bad.Add(codeGroupNotInInput, "%s: group %s not in snapshot", c[0].String, c[1].String)
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = query(ctx, db, cutListsSQL, func(c []sql.NullString) error {
		if n, _ := strconv.Atoi(c[2].String); n >= maxOnePage && source != SourceGAAD { // NULL: none
			bad.Add(codeListMayBeCut, "%s %s has %d entries: capture reads only the first page of %d, so the list may be cut", c[0].String, c[1].String, n, maxOnePage)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = query(ctx, db, boundarySQL, func(cols []sql.NullString) error {
		owner, arn, doc := cols[0].String, cols[1].String, cols[2]
		if !doc.Valid {
			bad.Add(codePolicyNotInInput, "%s: permissions boundary %s not in snapshot", owner, arn)
			return nil
		}
		d, faults := parseDocument(owner+" boundary "+arn, doc.String, false)
		if faults != nil {
			*bad = append(*bad, faults...)
			return nil
		}
		p := &out[index[owner]]
		p.boundary, p.boundaryARN = &d, arn
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = query(ctx, db, boundaryVersionsSQL, func(c []sql.NullString) error {
		d, faults := parseDocument(c[1].String, c[3].String, false)
		if faults != nil {
			return nil // versionsSQL reports it, once
		}
		p := &out[index[c[0].String]]
		p.boundaryVersions = append(p.boundaryVersions, policyVersion{id: c[1].String, isDefault: c[2].String == "1", doc: d})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = query(ctx, db, membershipSQL, func(c []sql.NullString) error {
		p := &out[index[c[0].String]]
		p.groups = append(p.groups, c[1].String)
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = query(ctx, db, ownPoliciesSQL, func(c []sql.NullString) error {
		p := &out[index[c[0].String]]
		if p.ownPolicies == nil {
			p.ownPolicies = map[string][]policyVersion{}
		}
		arn := c[1].String
		if !c[2].Valid {
			p.ownPolicies[arn] = nil // attached, but the snapshot has no versions
			return nil
		}
		d, faults := parseDocument(arn, c[4].String, false)
		if faults != nil {
			return nil // versionsSQL reports it, once
		}
		p.ownPolicies[arn] = append(p.ownPolicies[arn], policyVersion{id: c[2].String, isDefault: c[3].String == "1", doc: d})
		return nil
	})
	return out, err
}

// loadAccount reads what the resolvers need beyond the principals. Each
// query reads one table; nothing here combines tables.
func loadAccount(ctx context.Context, db *sql.DB, principals []principal, bad *transform.Violations) (*account, error) {
	a := &account{trustedBy: map[string][]string{}, principals: map[string]principal{}, assumes: map[string][]string{}, blocked: map[string][]roleRow{}, taken: map[string]took{}, inUse: map[string]string{}, trustNames: map[string][]roleRow{}, admins: map[string]bool{}}
	for _, p := range principals {
		a.principals[p.arn] = p
		a.inUse[nameKey(p.arn)] = p.arn
		switch p.kind {
		case "user":
			a.users = append(a.users, p.arn)
		case "role":
			a.roles = append(a.roles, p.arn)
		case "group":
			a.groups = append(a.groups, p.arn)
		}
	}
	err := query(ctx, db, versionsSQL, func(c []sql.NullString) error {
		label := "policy " + c[0].String + " version " + c[1].String
		if !c[2].Valid {
			bad.Add(codeDocumentInvalid, "%s: no document", label)
		} else if _, faults := parseDocument(label, c[2].String, false); faults != nil {
			*bad = append(*bad, faults...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = query(ctx, db, noDefaultVersionSQL, func(c []sql.NullString) error {
		bad.Add(codeDefaultMissing, "policy %s has versions but none is the default", c[0].String)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Trust policies decide which services may assume a role.
	err = query(ctx, db, trustSQL, func(c []sql.NullString) error {
		r := roleRow{arn: c[0].String}
		if c[1].Valid {
			d, faults := parseDocument(r.arn+" trust policy", c[1].String, true)
			if faults != nil {
				*bad = append(*bad, faults...)
				return nil
			}
			r.trust = d
		} // no trust policy: no one may assume it
		a.roleTrust = append(a.roleTrust, r)
		seen := map[string]bool{}
		for _, st := range r.trust.Statement {
			if st.Effect != effectAllow {
				continue
			}
			if _, ok := st.Allows("sts:AssumeRole"); !ok {
				continue
			}
			for _, who := range st.Principal.AWS {
				if strings.Contains(who, ":iam::") && !slices.ContainsFunc(a.trustNames[who], func(o roleRow) bool { return o.arn == r.arn }) {
					a.trustNames[who] = append(a.trustNames[who], r)
				}
			}
			for _, svc := range st.Principal.Service {
				svc = strings.TrimSuffix(svc, ".cn") // China: ec2.amazonaws.com.cn is ec2.amazonaws.com
				if !seen[svc] {
					seen[svc] = true
					a.trustedBy[svc] = append(a.trustedBy[svc], r.arn)
				}
			}
		}
		return nil
	})
	return a, err
}

// query runs q and calls row with each row's columns as nullable strings.
func query(ctx context.Context, db *sql.DB, q string, row func([]sql.NullString) error) error {
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	vals := make([]sql.NullString, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		if err := row(vals); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Reader returns the snapshot as obs.v0.1 JSON, for stave.Apply.
func (s *Snapshot) Reader() (io.Reader, error) {
	return transform.Observation(s.CapturedAt, transform.GeneratedBy{
		SourceType: s.source + ".sqlite", Tool: "privesc-transform", Provider: "aws", ToolVersion: s.ToolVersion, CollectedBy: s.CollectedBy,
	}, s.assets)
}

// Evidence returns why field (e.g. "create_access_key") is open on asset.
func (s *Snapshot) Evidence(assetID, field string) []Grant {
	return s.evidence[assetID][field]
}

// Document returns a policy named in a Grant as plain JSON, decoded: the text
// as captured, not edited or reordered. It is false for any other name.
func (s *Snapshot) Document(policy string) (json.RawMessage, bool) {
	text, ok := s.documents[policy]
	if !ok {
		return nil, false
	}
	return json.RawMessage(text), true
}

// Grants lists every grant with its control ID, sorted by asset, field and
// control. Join it to Stave's findings on AssetID and Control.
func (s *Snapshot) Grants() ([]ControlGrant, error) {
	paths := s.paths
	if paths == nil {
		var err error
		if paths, err = Paths(); err != nil {
			return nil, err
		}
	}
	controls := map[string][]string{} // field -> control IDs
	add := func(field, control string) {
		if !slices.Contains(controls[field], control) {
			controls[field] = append(controls[field], control)
		}
	}
	for _, p := range paths {
		add(p.Field, p.Control)
		if p.Also != nil {
			add(cmp.Or(p.Also.Field, p.Field), p.Also.Control)
		}
	}
	var out []ControlGrant
	for _, asset := range slices.Sorted(maps.Keys(s.evidence)) {
		for _, field := range s.Fields(asset) {
			for _, control := range slices.Sorted(slices.Values(controls[field])) {
				for _, g := range s.evidence[asset][field] {
					out = append(out, ControlGrant{asset, control, g})
				}
			}
		}
	}
	return out, nil
}

// Admin reports whether the principal surely has full access: has_admin_access is
// true. Its escalation fields are all closed only if it has no Deny or boundary
// that takes something away.
func (s *Snapshot) Admin(assetID string) bool { return s.admins[assetID] }

// Admins lists the already-admin principals, sorted.
func (s *Snapshot) Admins() []string {
	var out []string
	for a, ok := range s.admins {
		if ok {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// Fields lists the open escalation fields of an asset, sorted.
func (s *Snapshot) Fields(assetID string) []string {
	var fs []string
	for f := range s.evidence[assetID] {
		fs = append(fs, f)
	}
	sort.Strings(fs)
	return fs
}

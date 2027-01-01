package iam

import (
	"iter"
	"slices"
)

// certainty says whether somebody has full access (identity.policies.has_admin_access).
type certainty int

const (
	notAdmin certainty = iota
	maybeAdmin
	fullAdmin
)

// takeover are the IAM actions that decide it: who may do all of them on every
// resource can take over the account, whatever else is denied.
var takeover = append(slices.Clone(writes), "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
	"iam:UpdateAssumeRolePolicy", "iam:PassRole")

// allActions reports whether the Action of s has a pattern for all actions.
func allActions(s statement) bool {
	return slices.Contains(s.Action, "*") || slices.Contains(s.Action, "*:*")
}

// adminAccessOf decides has_admin_access. p needs an Allow of everything, or with
// NotAction, on every resource, and its boundary one too. Then the takeover actions
// that are left decide: all, none, or only some or only on some resources. What
// depends on a Condition that can't be decided is open, but a Deny with one is no
// protection, as in denied.
func adminAccessOf(p principal, now clock) certainty {
	both := limits(p)
	broad := fullAdmin
	for _, list := range both {
		broad = min(broad, allowedBy(list, now, func(s statement) bool { return allActions(s) || len(s.NotAction) > 0 }))
	}
	if broad == notAdmin {
		return notAdmin // as for most
	}
	least, most := broad, notAdmin
	for _, action := range takeover {
		covers := func(s statement) bool { _, ok := s.Allows(action); return ok }
		left := fullAdmin
		for _, list := range both {
			left = min(left, allowedBy(list, now, covers), undenied(list, p, now, covers))
		}
		least, most = min(least, left), max(most, left)
		if least < fullAdmin && most > notAdmin {
			return maybeAdmin // the others don't change it
		}
	}
	return most // all of them, or none
}

// limits lists the policies of p and, if it has one, its boundary: both must allow.
func limits(p principal) [][]policy {
	if p.boundary == nil {
		return [][]policy{p.policies}
	}
	return [][]policy{p.policies, {{Doc: *p.boundary}}}
}

// allowedBy is how sure it is that an Allow in list on every resource is one of
// those that is picks.
func allowedBy(list []policy, now clock, is func(statement) bool) certainty {
	out := notAdmin
	for s := range statementsOf(list) {
		if s.Effect != effectAllow || !slices.Contains(s.Resource, "*") || !is(s) {
			continue
		}
		if ok, undecided := applies(s, now); ok && len(undecided) == 0 {
			return fullAdmin
		} else if ok {
			out = maybeAdmin
		}
	}
	return out
}

// undenied is what the Deny statements in list that is picks leave of an IAM action:
// all, nothing, or only some resources.
func undenied(list []policy, p principal, now clock, is func(statement) bool) certainty {
	out := fullAdmin
	for s := range statementsOf(list) {
		if s.Effect != effectDeny || !is(s) {
			continue
		}
		if ok, undecided := applies(s, now); !ok || len(undecided) > 0 && !now.strict {
			continue
		}
		if slices.Contains(s.Resource, "*") {
			return notAdmin
		}
		if len(s.NotResource) > 0 && !slices.Contains(s.NotResource, "*") || slices.ContainsFunc(s.Resource, func(pattern string) bool {
			read, _, ok := readVariables(s, p, pattern)
			return ok && couldReachType(read, partition(p.arn)+"iam:")
		}) {
			out = maybeAdmin
		}
	}
	return out
}

// isAdmin reports whether p surely has full access.
func isAdmin(p principal, now clock) bool { return adminAccessOf(p, now) == fullAdmin }

// unlimited reports whether p may do everything, without any Deny and without a
// boundary that narrows it. Only then is every path closed: there is nothing to
// escalate to. Another admin keeps its paths, because no control reports a role
// for has_admin_access alone.
func unlimited(p principal, now clock) bool {
	for _, list := range limits(p) {
		if allowedBy(list, now, allActions) != fullAdmin {
			return false
		}
		for s := range statementsOf(list) {
			if s.Effect == effectDeny && !s.Idle() {
				return false
			}
		}
	}
	return true
}

func statementsOf(list []policy) iter.Seq[statement] {
	return func(yield func(statement) bool) {
		for _, pol := range list {
			for _, s := range pol.Doc.Statement {
				if !yield(s) {
					return
				}
			}
		}
	}
}

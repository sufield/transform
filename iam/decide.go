package iam

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"slices"
	"strings"
	"time"

	"github.com/sufield/transform/internal/policydoc"
)

// dateKeys are the condition keys the snapshot can decide: both read the
// time of the request, taken as the capture time (a token issued now).
var dateKeys = map[string]bool{"aws:tokenissuetime": true, "aws:currenttime": true}

// applies decides a statement's Condition against the capture time. It
// returns false when a decidable condition cannot hold, and the keys it
// cannot decide ("op:key"), which keep the statement in force.
func applies(s statement, now clock) (bool, []string) {
	var undecided []string
	for op, body := range s.Condition {
		var byKey map[string]json.RawMessage
		if json.Unmarshal(body, &byKey) != nil {
			undecided = append(undecided, op)
			continue
		}
		for key, raw := range byKey {
			holds, decided := decideDate(op, key, raw, now)
			if !decided {
				undecided = append(undecided, op+":"+key)
			} else if !holds {
				return false, nil
			}
		}
	}
	slices.Sort(undecided)
	return true, undecided
}

// decideDate handles Date* operators on dateKeys; several values are ORed.
func decideDate(op, key string, raw json.RawMessage, now clock) (holds, decided bool) {
	if !dateKeys[strings.ToLower(key)] {
		return false, false
	}
	vals, err := policydoc.OneOrMany[string](jsontext.NewDecoder(bytes.NewReader(raw)), `"`)
	if err != nil {
		return false, false
	}
	cmp := map[string]func(t time.Time) bool{
		"datelessthan":          func(t time.Time) bool { return now.Before(t) },
		"datelessthanequals":    func(t time.Time) bool { return !now.After(t) },
		"dategreaterthan":       func(t time.Time) bool { return now.After(t) },
		"dategreaterthanequals": func(t time.Time) bool { return !now.Before(t) },
	}[strings.ToLower(op)]
	if cmp == nil {
		return false, false
	}
	for _, v := range vals {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return false, false
		}
		if cmp(t) {
			return true, true
		}
	}
	return false, true
}

// denied reports whether an explicit Deny in p's policies or its boundary
// blocks action on resource. A Deny whose condition or policy variable the
// snapshot cannot settle does not block; it comes back as "Deny op:key".
func denied(p principal, action, resource string, now clock) (bool, []string) {
	var undecided []string
	docs := make([]document, 0, len(p.policies)+1)
	for _, pol := range p.policies {
		docs = append(docs, pol.Doc)
	}
	if p.boundary != nil {
		docs = append(docs, *p.boundary)
	}
	for _, d := range docs {
		for _, s := range d.Statement {
			if s.Effect != effectDeny {
				continue
			}
			now.spend(weight(s))
			if _, ok := s.Allows(action); !ok {
				continue
			}
			covered, variables := reach(s, p, resource)
			ok, und := applies(s, now)
			if !covered || !ok {
				continue
			}
			und = append(und, variables...)
			if len(und) == 0 || now.strict {
				return true, nil
			}
			for _, k := range und {
				undecided = append(undecided, "Deny "+k)
			}
		}
	}
	return false, undecided
}

// boundaryAllows reports whether p's permissions boundary, if any, allows
// action on resource. A boundary statement with undecided conditions or
// variables counts as allowing, so a gap never reads as safe.
func boundaryAllows(p principal, action, resource string, now clock) bool {
	if p.boundary == nil {
		return true
	}
	for _, s := range p.boundary.Statement {
		if s.Effect != effectAllow {
			continue
		}
		now.spend(weight(s))
		if _, ok := s.Allows(action); !ok {
			continue
		}
		ok, variables := reach(s, p, resource)
		if !ok || now.strict && len(variables) > 0 {
			continue
		}
		if ok, undecided := applies(s, now); ok && (len(undecided) == 0 || !now.strict) {
			return true
		}
	}
	return false
}

// permitted combines Deny and the boundary for one action on one resource.
func permitted(p principal, action, resource string, now clock) (bool, []string) {
	blocked, undecided := denied(p, action, resource, now)
	if blocked || !boundaryAllows(p, action, resource, now) {
		return false, nil
	}
	return true, undecided
}

// isAdmin: an unconditional Allow of every action on every resource, with no
// Deny anywhere and no boundary that narrows it. Such principals are listed
// as admins (identity.policies.has_admin_access), not as escalating.
func isAdmin(p principal, now clock) bool {
	full := func(d document) bool {
		for _, s := range d.Statement {
			if s.Effect == effectAllow && slices.Contains(s.Action, "*") && slices.Contains(s.Resource, "*") {
				if ok, und := applies(s, now); ok && len(und) == 0 {
					return true
				}
			}
		}
		return false
	}
	admin := false
	for _, pol := range p.policies {
		for _, s := range pol.Doc.Statement {
			if s.Effect == effectDeny && !s.Idle() {
				return false
			}
		}
		admin = admin || full(pol.Doc)
	}
	if p.boundary != nil && !full(*p.boundary) {
		return false
	}
	return admin
}

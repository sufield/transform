package transform

import "strings"

type policyVersion struct {
	id        string
	isDefault bool
	doc       document
}

// hasBroaderVersion reports whether one customer policy's versions include
// a non-default version that grants more than its default version.
func hasBroaderVersion(versions []policyVersion) bool {
	var def *document
	for i, v := range versions {
		if v.isDefault {
			def = &versions[i].doc
		}
	}
	if def == nil {
		return false
	}
	for _, v := range versions {
		if !v.isDefault && broader(v.doc, *def) {
			return true
		}
	}
	return false
}

// broader reports whether other allows an action pattern that def does not.
// An Allow with NotAction counts as allowing "*".
//
// shortcut: compares Allow action patterns only, ignoring Resource,
// Condition and Deny; upgrade to a full policy comparison if a lab needs a
// version that differs only in resources or conditions.
func broader(other, def document) bool {
	covered := func(pattern string) bool {
		for _, st := range def.Statement {
			if strings.EqualFold(st.Effect, "Allow") {
				if _, ok := allows(st, pattern); ok {
					return true
				}
			}
		}
		return false
	}
	for _, st := range other.Statement {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		pats := st.Action
		if len(st.NotAction) > 0 {
			pats = append(pats, "*")
		}
		for _, p := range pats {
			if !covered(p) {
				return true
			}
		}
	}
	return false
}

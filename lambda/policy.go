package lambda

import (
	"fmt"
	"strings"

	"github.com/sufield/transform/internal/policydoc"
)

// Access is what a policy says about callers without credentials.
type Access string

const (
	Open       Access = "open"        // anyone can call it
	NotOpen    Access = "not open"    // surely not just anyone
	NotCertain Access = "not certain" // the snapshot can't tell
)

// answer orders how sure something is, so that min is "and" and max is "or".
type answer int

const (
	no answer = iota
	maybe
	yes
)

const (
	invokeURL      = "lambda:InvokeFunctionUrl"
	invokeFunction = "lambda:InvokeFunction"
)

// target is a function or an alias, with the policy attached to it.
type target struct {
	arn    string
	policy policydoc.Document // without statements if there is none
}

// access says who can call the URL of t if its AuthType is NONE. A caller then
// needs both permissions. AWS asks for the second one on URLs made since
// October 2025, and the snapshot can't tell if an older URL works without it.
// function is the function of an alias, else nil: AWS doesn't say how far its
// policy counts for the alias, so what it says there is never certain.
func access(t target, function *target) Access {
	permission := func(action string) answer {
		allowed, denied := applies(t.policy, policydoc.Allow, action, t.arn), applies(t.policy, policydoc.Deny, action, t.arn)
		if function != nil {
			for _, arn := range []string{t.arn, function.arn} {
				allowed = max(allowed, min(maybe, applies(function.policy, policydoc.Allow, action, arn)))
				denied = max(denied, min(maybe, applies(function.policy, policydoc.Deny, action, arn)))
			}
		}
		return min(allowed, yes-denied)
	}
	return []Access{NotOpen, NotCertain, Open}[min(permission(invokeURL), max(maybe, permission(invokeFunction)))]
}

// applies reports whether doc has a statement with this effect for action on
// arn that covers a caller without credentials.
func applies(doc policydoc.Document, effect policydoc.Effect, action, arn string) answer {
	out := no
	for _, s := range doc.Statement {
		if _, ok := s.Allows(action); ok && s.Effect == effect && s.Everyone() {
			out = max(out, min(covers(s, arn), met(s.Condition, action)))
		}
	}
	return out
}

// covers reports whether s applies to arn. A variable could have any value.
func covers(s policydoc.Statement, arn string) answer {
	out := no
	for _, p := range append(s.Resource, s.NotResource...) { // a statement has only one of them
		if policydoc.Glob(p, arn) {
			out = yes
		} else if s.Variables && policydoc.Glob(policydoc.Variable.ReplaceAllString(p, "*"), arn) {
			out = max(out, maybe)
		}
	}
	if len(s.NotResource) > 0 {
		return yes - out
	}
	return out
}

// met reports whether a request for action from just anyone, through a URL with
// AuthType NONE, meets c.
func met(c policydoc.Condition, action string) answer {
	if c.Narrowed() {
		return no
	}
	out := yes
	for op := range c {
		for key, values := range c.Keys(op) {
			out = min(out, holds(op, key, values, action))
		}
	}
	return out
}

// holds knows the two condition keys of function URLs, each only on the action
// that AWS sends it with. Any other condition may be met or not.
func holds(op, key string, values policydoc.ConditionValues, action string) answer {
	var owner string
	var fits func(string) bool
	switch strings.ToLower(key) + " " + op {
	case "lambda:functionurlauthtype StringEquals":
		owner, fits = invokeURL, func(v string) bool { return v == "NONE" }
	case "lambda:functionurlauthtype StringLike":
		owner, fits = invokeURL, func(v string) bool { return policydoc.Glob(v, "NONE") }
	case "lambda:invokedviafunctionurl Bool":
		owner, fits = invokeFunction, func(v string) bool { return strings.EqualFold(v, "true") }
	default:
		return maybe
	}
	out := no
	for _, v := range values {
		text := fmt.Sprint(v) // a Bool may be true or "true"
		switch {
		case fits(text) && action == owner:
			return yes
		case fits(text), strings.Contains(text, "${"):
			out = maybe
		}
	}
	if len(values) == 0 {
		return maybe
	}
	return out
}

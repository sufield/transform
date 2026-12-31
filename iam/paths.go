package iam

import (
	_ "embed"
	"encoding/json"
)

// Path is one escalation path: the actions a principal needs, which
// resources the first action must reach (Target), and the obs.v0.1 field
// under identity.escalation that the Stave control reads. For PassRole
// paths the first action is iam:PassRole and Target is service_role: roles
// whose trust policy lets Service assume them.
type Path struct {
	PathfindingID string   `json:"pathfinding_id"`
	Actions       []string `json:"actions"`
	Target        string   `json:"target"`
	Service       string   `json:"service,omitempty"` // service_role: the service the passed role must trust
	// service_resource: existing resources of another service, which the
	// IAM-only snapshot does not capture. ResourcePrefix is their ARN prefix,
	// written for the partition aws.
	ResourcePrefix string `json:"resource_prefix,omitempty"`
	ResourceKind   string `json:"resource_kind,omitempty"`
	SameTarget     bool   `json:"same_target,omitempty"` // every action must reach the same resource
	// The path only uses what its target has: one that gives the principal no
	// more access than its own doesn't count.
	Compare bool `json:"compare,omitempty"`
	// The path changes a role: one that the principal can't come to act as
	// doesn't count.
	Usable bool `json:"usable,omitempty"`
	// The action that makes a new target for the path. Without it the path has
	// none: a new user has no password to change, and who creates a role writes
	// its trust policy anyway.
	Create  string `json:"create,omitempty"`
	Field   string `json:"field"`
	Control string `json:"control"`
	Also    *Also  `json:"also,omitempty"`
}

// Also is a second control on the same path. Fields are extra properties it
// reads on the path's field; Field and Target, when set, name a second
// escalation field computed for another target (privesc10's put_user_policy).
type Also struct {
	Control string   `json:"control"`
	Field   string   `json:"field,omitempty"`
	Target  string   `json:"target,omitempty"`
	Fields  []string `json:"fields"`
}

//go:embed paths.json
var pathsJSON []byte

// Paths returns the embedded path catalog.
func Paths() ([]Path, error) {
	var ps []Path
	return ps, json.Unmarshal(pathsJSON, &ps)
}

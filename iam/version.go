package iam

import (
	"crypto/sha256"
	"encoding/hex"
)

// release is raised by hand when the transform's output changes for a
// reason paths.json does not show (a rule in the code, the JSON layout).
const release = "22" // 2: identity.policies carries every statement; 3: granted_by has the grants of every open path of a field; 4: a policy that does not follow AWS's grammar is an input error; 5: paths in the partitions aws-us-gov and aws-cn; 6: an empty Action or Resource is kept, as an empty list; 7: policy variables are read as AWS does; 8: a policy version is broader by its resources, conditions and Deny too; 9: and is compared one action and resource at a time; 10: a target counts only if it gives the principal more access; 11: permission_delta; 12: a Deny or boundary of the principal counts only for what the target is allowed; 13: a target counts too if the principal can remove the Deny or boundary that blocks it; 14: so does its own Deny or boundary, a changed role counts only if the principal can use it, and roles that only AWS can change don't; 15: a target counts too if the principal can create it, and a user if the principal can put it in a group that gives more; 16: a path whose search takes too many steps is open, and latent says that it was not worked out fully; 17: reaches, the most that a path leads to; 18: an action that opens stored data to someone is sensitive, and stored_data says what is sure beside unknown; 19: so is one that deletes stored data, turns off logging or detection, or stops what runs; 20: and one that removes a guard, such as a backup lock; 21: but not one that only turns off MFA, opens or attaches a security group or changes an API, and vectors and S3 Files count as stored data; 22: has_admin_access is true also for *:*, for NotAction and with a Deny, if who has it can still take over the account, and left out if that can't be told

// Version names this build of the transform: the release, a "+", and the
// first 12 hex digits of the SHA-256 of the embedded paths.json, so a
// changed path table changes the version even if nobody raised release.
var Version = func() string {
	s := sha256.Sum256(pathsJSON)
	return release + "+" + hex.EncodeToString(s[:])[:12]
}()

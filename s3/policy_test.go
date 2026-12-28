package s3

import (
	"strings"
	"testing"
)

const (
	bucket  = `"Resource":"arn:aws:s3:::b"`
	objects = `"Resource":"arn:aws:s3:::b/*"`
	both    = `"Resource":["arn:aws:s3:::b","arn:aws:s3:::b/*"]`
	read    = `"Action":"s3:GetObject"`
	list    = `"Action":"s3:ListBucket"`
	all     = `"Action":"s3:*"`
	who     = `"Principal":"*"`
)

func allow(parts ...string) string { return `{"Effect":"Allow",` + strings.Join(parts, ",") + `}` }
func deny(parts ...string) string  { return `{"Effect":"Deny",` + strings.Join(parts, ",") + `}` }
func when(condition string) string { return `"Condition":{` + condition + `}` }

// What a bucket policy lets anyone on the internet do. A statement counts
// unless it is certain that it doesn't.
func TestPolicy(t *testing.T) {
	open := allow(who, all, both)
	for _, c := range []struct {
		name       string
		statements []string
		read, list bool
	}{
		{"no statements", nil, false, false},

		// the principal
		{"everyone, as a string", []string{allow(who, read, objects)}, true, false},
		{"everyone, as AWS", []string{allow(`"Principal":{"AWS":"*"}`, read, objects)}, true, false},
		{"everyone, in a list", []string{allow(`"Principal":{"AWS":["111122223333","*"]}`, read, objects)}, true, false},
		{"one account", []string{allow(`"Principal":{"AWS":"111122223333"}`, all, both)}, false, false},
		{"a service", []string{allow(`"Principal":{"Service":"cloudfront.amazonaws.com"}`, all, both)}, false, false},
		{"nobody", []string{allow(`"Principal":{}`, all, both)}, false, false},
		{"everyone but one", []string{allow(`"NotPrincipal":{"AWS":"arn:aws:iam::111122223333:user/u"}`, all, both)}, true, true},

		// the action and the resource must fit each other
		{"read on the bucket only", []string{allow(who, read, bucket)}, false, false},
		{"list on the objects only", []string{allow(who, list, objects)}, false, false},
		{"list", []string{allow(who, list, bucket)}, false, true},
		{"action in another case", []string{allow(who, `"Action":"S3:getobject"`, objects)}, true, false},
		{"action with a wildcard", []string{allow(who, `"Action":["s3:Get*","s3:List*"]`, both)}, true, true},
		{"old versions of the objects", []string{allow(who, `"Action":["s3:GetObjectVersion","s3:ListBucketVersions"]`, both)}, true, true},
		{"only write", []string{allow(who, `"Action":"s3:PutObject"`, objects)}, false, false},
		{"only the location", []string{allow(who, `"Action":"s3:GetBucketLocation"`, bucket)}, false, false},
		{"NotAction", []string{allow(who, `"NotAction":"s3:Get*"`, both)}, false, true},
		{"every resource", []string{allow(who, all, `"Resource":"*"`)}, true, true},
		{"one folder", []string{allow(who, read, `"Resource":"arn:aws:s3:::b/public/*"`)}, true, false},
		{"one object", []string{allow(who, read, `"Resource":"arn:aws:s3:::b/index.html"`)}, true, false},
		{"one kind of object in any bucket", []string{allow(who, read, `"Resource":"arn:aws:s3:::*.html"`)}, true, false},
		{"another bucket with a longer name", []string{allow(who, all, `"Resource":["arn:aws:s3:::b2","arn:aws:s3:::b2/*"]`)}, false, false},
		{"NotResource leaves the objects", []string{allow(who, all, `"NotResource":"arn:aws:s3:::b"`)}, true, false},
		{"NotResource leaves the bucket", []string{allow(who, all, `"NotResource":"arn:aws:s3:::b/*"`)}, false, true},
		{"NotResource leaves some objects", []string{allow(who, read, `"NotResource":"arn:aws:s3:::b/secret/*"`)}, true, false},
		{"NotResource with a variable", []string{allow(who, read, `"NotResource":"arn:aws:s3:::b/${aws:username}*"`)}, true, false},
		{"a variable in Resource", []string{allow(who, read, `"Resource":"arn:aws:s3:::b/${aws:username}/*"`)}, true, false},
		{"a variable instead of the bucket", []string{allow(who, all, `"Resource":"arn:aws:s3:::${aws:username}"`)}, true, true},

		// a Condition closes a statement only with fixed values that say who or where from
		{"one VPC", []string{allow(who, all, both, when(`"StringEquals":{"aws:SourceVpc":"vpc-1"}`))}, false, false},
		{"one endpoint, key in another case", []string{allow(who, all, both, when(`"StringLike":{"AWS:sourcevpce":["vpce-1","vpce-2"]}`))}, false, false},
		{"one organization", []string{allow(who, all, both, when(`"StringEquals":{"aws:PrincipalOrgID":"o-1"}`))}, false, false},
		{"one distribution", []string{allow(who, all, both, when(`"ArnLike":{"aws:SourceArn":"arn:aws:cloudfront::111122223333:distribution/E1"}`))}, false, false},
		{"organization paths", []string{allow(who, all, both, when(`"ForAnyValue:StringEquals":{"aws:PrincipalOrgPaths":"o-1/r-1/"}`))}, false, false},
		{"a second condition too", []string{allow(who, all, both, when(`"Bool":{"aws:SecureTransport":"true"},"StringEquals":{"aws:SourceVpc":"vpc-1"}`))}, false, false},
		{"any VPC", []string{allow(who, all, both, when(`"StringLike":{"aws:SourceVpc":"vpc-*"}`))}, true, true},
		{"one fixed value and one wildcard", []string{allow(who, all, both, when(`"StringLike":{"aws:SourceVpc":["vpc-1","*"]}`))}, true, true},
		{"a variable as the value", []string{allow(who, all, both, when(`"StringEquals":{"aws:SourceVpc":"${aws:SourceVpc}"}`))}, true, true},
		{"no values", []string{allow(who, all, both, when(`"StringEquals":{"aws:SourceVpc":[]}`))}, true, true},
		{"only if the key is there", []string{allow(who, all, both, when(`"StringEqualsIfExists":{"aws:SourceVpc":"vpc-1"}`))}, true, true},
		{"all values, also none", []string{allow(who, all, both, when(`"ForAllValues:StringEquals":{"aws:PrincipalOrgPaths":"o-1/r-1/"}`))}, true, true},
		{"not one VPC", []string{allow(who, all, both, when(`"StringNotEquals":{"aws:SourceVpc":"vpc-1"}`))}, true, true},
		{"HTTPS", []string{allow(who, all, both, when(`"Bool":{"aws:SecureTransport":"true"}`))}, true, true},
		{"a web page, which anyone can claim", []string{allow(who, all, both, when(`"StringEquals":{"aws:Referer":"https://example.com/"}`))}, true, true},
		{"a variable with a default as the value", []string{allow(who, all, both, when(`"StringEquals":{"aws:PrincipalOrgID":"${aws:PrincipalOrgID, 'o-1'}"}`))}, true, true},
		{"one character left open", []string{allow(who, all, both, when(`"StringLike":{"aws:SourceAccount":"11112222333?"}`))}, true, true},
		{"one user ID", []string{allow(who, all, both, when(`"StringEquals":{"aws:userid":"AIDAEXAMPLEID"}`))}, false, false},
		{"every session of a role, AROLEID:*", []string{allow(who, all, both, when(`"StringLike":{"aws:userid":"AROLEID:*"}`))}, true, true},
		{"the same beside a fixed user ID", []string{allow(who, all, both, when(`"StringLike":{"aws:userid":["AIDAEXAMPLEID","AROLEID:*"]}`))}, true, true},
		{"unknown operator", []string{allow(who, all, both, when(`"StringSame":{"aws:SourceVpc":"vpc-1"}`))}, true, true},

		// addresses, with AWS's limits: /8 for IPv4, /32 for IPv6
		{"one address", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"203.0.113.7"}`))}, false, false},
		{"ranges", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":["10.0.0.0/8","203.0.113.0/24","2001:db8::/32"]}`))}, false, false},
		{"the private ranges", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]}`))}, false, false},
		{"IPv4 at the limit", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"203.0.0.0/8"}`))}, false, false},
		{"IPv4 past the limit", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"202.0.0.0/7"}`))}, true, true},
		{"a private range and its public neighbor", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"10.0.0.0/7"}`))}, true, true},
		{"IPv6 at the limit", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"2001:db8::/32"}`))}, false, false},
		{"IPv6 past the limit", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"2001:db8::/31"}`))}, true, true},
		{"the whole internet", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"0.0.0.0/0"}`))}, true, true},
		{"half of it", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":["203.0.113.0/24","128.0.0.0/1"]}`))}, true, true},
		{"IPv6, too wide", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"2000::/3"}`))}, true, true},
		{"IPv4 inside IPv6", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"::ffff:0.0.0.0/96"}`))}, true, true},
		{"not an address", []string{allow(who, all, both, when(`"IpAddress":{"aws:SourceIp":"home"}`))}, true, true},
		{"not these addresses", []string{allow(who, all, both, when(`"NotIpAddress":{"aws:SourceIp":"203.0.113.0/24"}`))}, true, true},

		// a Deny closes only if it surely covers the whole of it, for everyone
		{"Deny all", []string{open, deny(who, all, both)}, false, false},
		{"Deny first", []string{deny(who, all, `"Resource":"*"`), open}, false, false},
		{"Deny read", []string{open, deny(who, read, objects)}, true, true}, // old versions stay
		{"Deny every read", []string{open, deny(who, `"Action":"s3:GetObject*"`, objects)}, false, true},
		{"Deny one folder", []string{open, deny(who, all, `"Resource":"arn:aws:s3:::b/secret/*"`)}, true, true},
		{"Deny the folder that is open", []string{allow(who, read, `"Resource":"arn:aws:s3:::b/a/b/*"`), deny(who, all, `"Resource":"arn:aws:s3:::b/a/*"`)}, false, false},
		{"Deny less than is open", []string{allow(who, read, `"Resource":"arn:aws:s3:::b/a*"`), deny(who, all, `"Resource":"arn:aws:s3:::b/a?"`)}, true, false},
		{"Deny without HTTPS", []string{open, deny(who, all, both, when(`"Bool":{"aws:SecureTransport":"false"}`))}, true, true},
		{"Deny one account", []string{open, deny(`"Principal":{"AWS":"111122223333"}`, all, both)}, true, true},
		{"Deny everyone but one", []string{open, deny(`"NotPrincipal":{"AWS":"arn:aws:iam::111122223333:user/u"}`, all, both)}, false, false},
		{"Deny nobody", []string{open, deny(`"NotPrincipal":{"AWS":"*"}`, all, both)}, true, true},
		{"Deny with a variable", []string{open, deny(who, all, `"Resource":["arn:aws:s3:::${aws:username}*"]`)}, true, true},
		{"Deny all but some", []string{open, deny(who, all, `"NotResource":"arn:aws:s3:::b/public/*"`)}, true, true},
	} {
		db := newDB(t, "b")
		policy := `{"Version":"2012-10-17","Statement":[` + strings.Join(c.statements, ",") + `]}`
		exec(t, db, `UPDATE s3_bucket SET policy = ?, object_ownership_controls = ?`, policy, enforced) // no ACLs: only the policy decides
		if read, list := access(t, db); read != yes(c.read) || list != yes(c.list) {
			t.Errorf("%s: read %v list %v, want %v %v", c.name, read, list, c.read, c.list)
		}
	}
}

// A Deny in the policy also stops what the ACL gives.
func TestDenyClosesTheACL(t *testing.T) {
	db := newDB(t, "b")
	exec(t, db, `UPDATE s3_bucket SET acl = ?, policy = ?`, publicList, `{"Statement":[`+deny(who, `"Action":"s3:List*"`, bucket)+`]}`)
	if _, list := access(t, db); list != "false" {
		t.Error("the policy denies the list to everyone")
	}
}

// Without Version 2012-10-17, ${aws:username} is text and not a variable.
func TestVariableInAnOldPolicy(t *testing.T) {
	db := newDB(t, "b")
	exec(t, db, `UPDATE s3_bucket SET object_ownership_controls = ?, policy = ?`, enforced, `{"Statement":[`+allow(who, all, `"Resource":"arn:aws:s3:::${aws:username}"`)+`]}`)
	if read, list := access(t, db); read != "false" || list != "false" {
		t.Errorf("read %v list %v: no bucket has that name", read, list)
	}
}

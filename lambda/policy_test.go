package lambda

import (
	"strings"
	"testing"
)

const (
	fn      = `"Resource":"arn:aws:lambda:us-east-1:111122223333:function:f"`
	alias   = `"Resource":"arn:aws:lambda:us-east-1:111122223333:function:f:prod"`
	who     = `"Principal":"*"`
	useURL  = `"Action":"lambda:InvokeFunctionUrl"`
	invoke  = `"Action":"lambda:InvokeFunction"`
	both    = `"Action":["lambda:InvokeFunctionUrl","lambda:InvokeFunction"]`
	authKey = `"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}`
	viaKey  = `"Bool":{"lambda:InvokedViaFunctionUrl":"true"}`
)

func allow(parts ...string) string { return `{"Effect":"Allow",` + strings.Join(parts, ",") + `}` }
func deny(parts ...string) string  { return `{"Effect":"Deny",` + strings.Join(parts, ",") + `}` }
func when(condition string) string { return `"Condition":{` + condition + `}` }

func policy(statements ...string) string {
	return `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
}

// The two statements that AWS adds for a URL with AuthType NONE.
var (
	first  = allow(who, useURL, fn, when(authKey))
	second = allow(who, invoke, fn, when(viaKey))
)

// What the policy says about callers without credentials, on a URL with
// AuthType NONE. Open and not open are only for what is certain.
func TestPolicy(t *testing.T) {
	for _, c := range []struct {
		name       string
		statements []string
		want       Access
	}{
		{"no statements", nil, NotOpen},
		{"what AWS adds", []string{first, second}, Open},
		{"without conditions", []string{allow(who, both, fn)}, Open},

		// both permissions
		{"only InvokeFunctionUrl: an older URL may work without the other", []string{first}, NotCertain},
		{"only InvokeFunction", []string{second}, NotOpen},
		{"a wildcard", []string{allow(who, `"Action":"lambda:Invoke*"`, fn)}, Open},
		{"in another case", []string{allow(who, `"Action":"LAMBDA:invokefunction*"`, fn)}, Open},
		{"NotAction", []string{allow(who, `"NotAction":"lambda:InvokeFunction"`, fn)}, NotCertain},
		{"other actions", []string{allow(who, `"Action":"lambda:GetFunction"`, fn)}, NotOpen},

		// the principal
		{"everyone, as AWS", []string{allow(`"Principal":{"AWS":["111122223333","*"]}`, both, fn)}, Open},
		{"one account", []string{allow(`"Principal":{"AWS":"111122223333"}`, both, fn)}, NotOpen},
		{"a service", []string{allow(`"Principal":{"Service":"s3.amazonaws.com"}`, both, fn)}, NotOpen},
		{"everyone but one", []string{allow(`"NotPrincipal":{"AWS":"111122223333"}`, both, fn)}, Open},
		{"one permission for everyone, one for an account", []string{first, allow(`"Principal":{"AWS":"111122223333"}`, invoke, fn)}, NotCertain},

		// the resource
		{"every resource", []string{allow(who, both, `"Resource":"*"`)}, Open},
		{"another function", []string{allow(who, both, `"Resource":"arn:aws:lambda:us-east-1:111122223333:function:f2"`)}, NotOpen},
		{"an alias, not the function", []string{allow(who, both, alias)}, NotOpen},
		{"NotResource leaves it", []string{allow(who, both, `"NotResource":"arn:aws:lambda:us-east-1:111122223333:function:f2"`)}, Open},
		{"NotResource names it", []string{allow(who, both, `"NotResource":"arn:aws:lambda:*"`)}, NotOpen},
		{"a variable", []string{allow(who, both, `"Resource":"arn:aws:lambda:us-east-1:111122223333:function:${aws:username}"`)}, NotCertain},
		{"NotResource with a variable", []string{allow(who, both, `"NotResource":"arn:aws:lambda:us-east-1:111122223333:function:${aws:username}"`)}, NotCertain},

		// the two conditions of function URLs keep nobody out, unless they ask for something else
		{"both conditions, keys in another case", []string{allow(who, useURL, fn, when(`"StringEquals":{"LAMBDA:functionurlauthtype":["NONE"]}`)), allow(who, invoke, fn, when(`"Bool":{"lambda:invokedviafunctionurl":true}`))}, Open},
		{"only for AWS_IAM", []string{allow(who, useURL, fn, when(`"StringEquals":{"lambda:FunctionUrlAuthType":"AWS_IAM"}`)), second}, NotOpen},
		{"for either type", []string{allow(who, useURL, fn, when(`"StringEquals":{"lambda:FunctionUrlAuthType":["AWS_IAM","NONE"]}`)), second}, Open},
		{"any type", []string{allow(who, useURL, fn, when(`"StringLike":{"lambda:FunctionUrlAuthType":"*"}`)), second}, Open},
		{"only outside the URL", []string{first, allow(who, invoke, fn, when(`"Bool":{"lambda:InvokedViaFunctionUrl":"false"}`))}, NotCertain},
		{"a key of the other permission", []string{allow(who, both, fn, when(authKey))}, NotCertain},
		{"no values", []string{allow(who, useURL, fn, when(`"StringEquals":{"lambda:FunctionUrlAuthType":[]}`)), second}, NotCertain},
		{"a variable as the value", []string{allow(who, useURL, fn, when(`"StringEquals":{"lambda:FunctionUrlAuthType":"${lambda:FunctionUrlAuthType}"}`)), second}, NotCertain},
		{"another operator", []string{allow(who, useURL, fn, when(`"StringNotEquals":{"lambda:FunctionUrlAuthType":"AWS_IAM"}`)), second}, NotCertain},

		// other conditions: s3/policy_test.go has the full list of those that narrow
		{"one organization", []string{allow(who, both, fn, when(`"StringEquals":{"aws:PrincipalOrgID":"o-1"}`))}, NotOpen},
		{"one address, beside a URL condition", []string{allow(who, useURL, fn, when(authKey+`,"IpAddress":{"aws:SourceIp":"203.0.113.7"}`)), second}, NotOpen},
		{"the whole internet", []string{allow(who, both, fn, when(`"IpAddress":{"aws:SourceIp":"0.0.0.0/0"}`))}, NotCertain},
		{"a condition we can't judge", []string{allow(who, both, fn, when(`"StringEquals":{"aws:Referer":"https://example.com/"}`))}, NotCertain},

		// a Deny
		{"Deny all", []string{first, second, deny(who, `"Action":"lambda:*"`, fn)}, NotOpen},
		{"Deny the URL", []string{deny(who, useURL, `"Resource":"*"`), first, second}, NotOpen},
		{"Deny AuthType NONE", []string{first, second, deny(who, useURL, fn, when(authKey))}, NotOpen},
		{"Deny AWS_IAM", []string{first, second, deny(who, useURL, fn, when(`"StringEquals":{"lambda:FunctionUrlAuthType":"AWS_IAM"}`))}, Open},
		{"Deny the second permission", []string{first, second, deny(who, invoke, fn)}, NotCertain},
		{"Deny one account", []string{first, second, deny(`"Principal":{"AWS":"111122223333"}`, both, fn)}, Open},
		{"Deny everyone but one", []string{first, second, deny(`"NotPrincipal":{"AWS":"111122223333"}`, both, fn)}, NotOpen},
		{"Deny nobody", []string{first, second, deny(`"NotPrincipal":{"AWS":"*"}`, both, fn)}, Open},
		{"Deny one address", []string{first, second, deny(who, both, fn, when(`"IpAddress":{"aws:SourceIp":"203.0.113.7"}`))}, Open},
		{"Deny with a condition we can't judge", []string{first, second, deny(who, both, fn, when(`"Bool":{"aws:SecureTransport":"false"}`))}, NotCertain},
		{"Deny another function", []string{first, second, deny(who, both, `"Resource":"arn:aws:lambda:us-east-1:111122223333:function:f2"`)}, Open},
		{"Deny with a variable", []string{first, second, deny(who, both, `"Resource":"arn:aws:lambda:us-east-1:111122223333:function:${aws:username}"`)}, NotCertain},
	} {
		db := newDB(t, "f")
		exec(t, db, `UPDATE lambda_function SET url_config = ?, policy = ?`, urlNone, policy(c.statements...))
		if got := run(t, db).URLs(arn("f"))[0].Access; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// An alias has a policy of its own. The one of the function may count for its
// aliases too, so what it says about them is not certain.
func TestAliasPolicy(t *testing.T) {
	open := policy(allow(who, both, alias))
	for _, c := range []struct {
		name            string
		function, alias any
		want            Access
	}{
		{"no policies", nil, nil, NotOpen},
		{"the alias's own", nil, open, Open},
		{"the alias's own, one permission", nil, policy(allow(who, useURL, alias)), NotCertain},
		{"the function's", policy(first, second), nil, NotCertain},
		{"the function's, with a wildcard", policy(allow(who, both, `"Resource":"arn:aws:lambda:us-east-1:111122223333:function:f:*"`)), nil, NotCertain},
		{"the function's, for an account", policy(allow(`"Principal":{"AWS":"111122223333"}`, both, fn)), nil, NotOpen},
		{"the function's Deny", policy(deny(who, both, fn)), open, NotCertain},
		{"the alias's own Deny", policy(first, second), policy(deny(who, both, alias)), NotOpen},
	} {
		db := newDB(t, "f")
		addAlias(t, db, "f", "prod", urlNone, c.alias)
		exec(t, db, `UPDATE lambda_function SET policy = ?`, c.function)
		if got := run(t, db).URLs(arn("f")); len(got) != 1 || got[0] != (URL{"prod", "NONE", c.want}) {
			t.Errorf("%s: %v, want %s", c.name, got, c.want)
		}
	}
}

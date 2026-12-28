package policydoc

import (
	"strings"
	"testing"
)

// iam/parse_test.go tests the grammar in every place an IAM policy can come
// from. Here is what differs by Kind, and what only this package can see.
func TestKinds(t *testing.T) {
	const (
		who  = `"Principal":"*"`
		what = `"Resource":"*"`
	)
	for _, c := range []struct {
		name, rest string
		codes      map[Kind]string // "" is accepted
	}{
		{"principal and resource", who + "," + what, map[Kind]string{Identity: CodeInvalid, Trust: "", Resource: ""}},
		{"only a principal", who, map[Kind]string{Trust: "", Resource: CodeNoResource}},
		{"only a resource", what, map[Kind]string{Identity: "", Trust: CodeNoPrincipal, Resource: CodeNoPrincipal}},
		{"both kinds of principal", who + `,"NotPrincipal":{"AWS":"*"},` + what, map[Kind]string{Trust: CodeInvalid, Resource: CodeInvalid}},
		{"both kinds of resource", who + `,"NotResource":"a",` + what, map[Kind]string{Resource: CodeInvalid}},
	} {
		for kind, want := range c.codes {
			_, bad := Parse("bucket b", `{"Statement":{"Effect":"Allow","Action":"s3:GetObject",`+c.rest+`}}`, kind)
			got := ""
			if len(bad) > 0 {
				got = bad[0].Code
				if !strings.Contains(bad[0].Message, "bucket b statement #0") {
					t.Errorf("%s: does not name the policy and statement: %s", c.name, bad[0].Message)
				}
			}
			if got != want || len(bad) > 1 {
				t.Errorf("%s, kind %d: %v, want %q", c.name, kind, bad, want)
			}
		}
	}
}

// Fields that are not in AWS's grammar are not keys of a policy.
func TestOwnFieldsAreNotKeys(t *testing.T) {
	for _, doc := range []string{
		`{"Text":"x","Statement":[]}`,
		`{"Statement":[{"Variables":true,"Effect":"Allow","Action":"a:b","Resource":"*"}]}`,
		`{"Statement":[{"Effect":"Allow","Action":"a:b","Resource":"*","Principal":{"Present":true}}]}`,
		`{"-":"x","Statement":[]}`,
	} {
		if _, bad := Parse("p", doc, Resource); len(bad) != 1 || bad[0].Code != CodeInvalid || !strings.Contains(bad[0].Message, "unknown") {
			t.Errorf("%s: %v", doc, bad)
		}
	}
}

func TestAllows(t *testing.T) {
	for _, c := range []struct {
		s    Statement
		want string
	}{
		{Statement{Action: Strings{"s3:getobject"}}, "named"},
		{Statement{Action: Strings{"s3:GetObject", "s3:Get*"}}, "wildcard"},
		{Statement{Action: Strings{"s3:PutObject"}}, ""},
		{Statement{NotAction: Strings{"s3:Put*"}}, "not_action"},
		{Statement{NotAction: Strings{"s3:Get*"}}, ""},
		{Statement{Action: Strings{}}, ""},
	} {
		if got, ok := c.s.Allows("s3:GetObject"); got != c.want || ok != (c.want != "") {
			t.Errorf("%+v: %q %v, want %q", c.s, got, ok, c.want)
		}
	}
}

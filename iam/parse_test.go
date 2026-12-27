package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/sufield/transform"
)

// badDocuments breaks one rule each. WHERE stands for the part that differs:
// a Resource in an identity policy, a Principal in a trust policy.
var badDocuments = []struct {
	name, only string // only: "identity" or "trust", "" for both
	doc        string
	code, key  string // what the error says
}{
	{"misspelled key of the policy", "", `{"Statment":[]}`, codeDocumentInvalid, "Statment"},
	{"key of the policy in another case", "", `{"statement":[]}`, codeDocumentInvalid, "statement"},
	{"misspelled key of a statement", "", `{"Statement":[{"Effect":"Deny","Action":"s3:*",WHERE,"Condtion":{"Bool":{"aws:SecureTransport":"false"}}}]}`, codeDocumentInvalid, "Condtion"},
	{"key of a statement in another case", "", `{"Statement":{"effect":"Allow","Action":"s3:*",WHERE}}`, codeDocumentInvalid, "effect"},
	{"misspelled key of a principal", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":{"Servce":"ec2.amazonaws.com"}}]}`, codeDocumentInvalid, "Servce"},
	{"misspelled key of a NotPrincipal", "trust", `{"Statement":[{"Effect":"Deny","Action":"s3:*","NotPrincipal":{"aws":"*"}}]}`, codeDocumentInvalid, "aws"},
	{"same key twice in the policy", "", `{"Statement":[],"Statement":[]}`, codeDocumentInvalid, "Statement"},
	{"same key twice in a statement", "", `{"Statement":[{"Effect":"Deny","Effect":"Allow","Action":"s3:*",WHERE}]}`, codeDocumentInvalid, "Effect"},
	{"same key twice in a principal", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":{"AWS":"*","AWS":"*"}}]}`, codeDocumentInvalid, "AWS"},
	{"same operator twice", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":{"Bool":{"a:b":"c"},"Bool":{}}}]}`, codeDocumentInvalid, "Bool"},
	{"same condition key twice", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":{"Bool":{"a:b":"c","a:b":"d"}}}]}`, codeDocumentInvalid, "a:b"},
	{"text after the end", "", `{"Statement":[]} {}`, codeDocumentInvalid, "after top-level value"},
	{"not JSON", "", `{"Statement":[`, codeDocumentInvalid, "Statement"},
	{"no Statement", "", `{"Version":"2012-10-17"}`, codeDocumentInvalid, "Statement"},
	{"null Statement", "", `{"Statement":null}`, codeDocumentInvalid, "Statement"},
	{"null in the list of statements", "", `{"Statement":[null]}`, codeDocumentInvalid, "Statement"},
	{"unknown Version", "", `{"Version":"2012-10-18","Statement":[]}`, codeDocumentInvalid, "Version"},
	{"empty Version", "", `{"Version":"","Statement":[]}`, codeDocumentInvalid, "Version"},
	{"null Version", "", `{"Version":null,"Statement":[]}`, codeDocumentInvalid, "Version"},
	{"Effect in another case", "", `{"Statement":[{"Effect":"allow","Action":"s3:*",WHERE}]}`, codeStatementEffect, "Effect"},
	{"no Effect", "", `{"Statement":[{"Action":"s3:*",WHERE}]}`, codeStatementEffect, "Effect"},
	{"Action and NotAction", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*","NotAction":"s3:*",WHERE}]}`, codeDocumentInvalid, "NotAction"},
	{"no Action or NotAction", "", `{"Statement":[{"Effect":"Allow",WHERE}]}`, codeStatementNoAction, "NotAction"},
	{"Resource and NotResource", "identity", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","NotResource":"*"}]}`, codeDocumentInvalid, "NotResource"},
	{"no Resource or NotResource", "identity", `{"Statement":[{"Effect":"Allow","Action":"s3:*"}]}`, codeStatementNoResource, "NotResource"},
	{"Principal in an identity policy", "identity", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Principal":"*"}]}`, codeDocumentInvalid, "Principal"},
	{"NotPrincipal in an identity policy", "identity", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","NotPrincipal":{"AWS":"*"}}]}`, codeDocumentInvalid, "NotPrincipal"},
	{"null Principal in an identity policy", "identity", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Principal":null}]}`, codeDocumentInvalid, "Principal"},
	{"Principal and NotPrincipal", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":"*","NotPrincipal":{"AWS":"*"}}]}`, codeDocumentInvalid, "NotPrincipal"},
	{"no Principal or NotPrincipal", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*"}]}`, codeStatementNoPrincipal, "NotPrincipal"},
	{"null Action", "", `{"Statement":[{"Effect":"Allow","Action":null,WHERE}]}`, codeDocumentInvalid, "Action"},
	{"empty list of actions", "", `{"Statement":[{"Effect":"Allow","Action":[],WHERE}]}`, codeDocumentInvalid, "Action"},
	{"null in a list of actions", "", `{"Statement":[{"Effect":"Allow","Action":["s3:GetObject",null],WHERE}]}`, codeDocumentInvalid, "Action"},
	{"number in a list of actions", "", `{"Statement":[{"Effect":"Allow","NotAction":["s3:GetObject",1],WHERE}]}`, codeDocumentInvalid, "NotAction"},
	{"list in a list of actions", "", `{"Statement":[{"Effect":"Allow","Action":[["s3:GetObject"]],WHERE}]}`, codeDocumentInvalid, "Action"},
	{"null Resource", "identity", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":null}]}`, codeDocumentInvalid, "Resource"},
	{"empty list of resources", "identity", `{"Statement":[{"Effect":"Allow","Action":"s3:*","NotResource":[]}]}`, codeDocumentInvalid, "NotResource"},
	{"object as Resource", "identity", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":{}}]}`, codeDocumentInvalid, "Resource"},
	{"number as principal", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":{"AWS":123456789012}}]}`, codeDocumentInvalid, "AWS"},
	{"null as principal", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":{"Service":null}}]}`, codeDocumentInvalid, "Service"},
	{"empty list of principals", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":{"Federated":[]}}]}`, codeDocumentInvalid, "Federated"},
	{"null in a list of principals", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":{"CanonicalUser":["a",null]}}]}`, codeDocumentInvalid, "CanonicalUser"},
	{"Principal that is another string", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":"ec2.amazonaws.com"}]}`, codeDocumentInvalid, "Principal"},
	{"Principal without keys", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":{}}]}`, codeDocumentInvalid, "Principal"},
	{"null Principal", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":null,"NotPrincipal":{"AWS":"*"}}]}`, codeDocumentInvalid, "Principal"},
	{"list as Principal", "trust", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Principal":["*"]}]}`, codeDocumentInvalid, "Principal"},
	{"null Condition", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":null}]}`, codeDocumentInvalid, "Condition"},
	{"operator without keys", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":{"Bool":"true"}}]}`, codeDocumentInvalid, "Bool"},
	{"null operator", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":{"Bool":null}}]}`, codeDocumentInvalid, "Bool"},
	{"object as condition value", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":{"Bool":{"a:b":{}}}}]}`, codeDocumentInvalid, "a:b"},
	{"null in a list of condition values", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":{"Bool":{"a:b":["c",null]}}}]}`, codeDocumentInvalid, "a:b"},
}

// goodDocuments are accepted by AWS, so by transform.
var goodDocuments = []struct{ name, only, doc string }{
	{"Statement as one object", "", `{"Statement":{"Effect":"Allow","Action":"s3:*",WHERE}}`},
	{"Statement as a list, every key of the policy", "", `{"Version":"2012-10-17","Id":"x","Statement":[{"Sid":"A","Effect":"Allow","Action":"s3:*",WHERE},{"Effect":"Deny","NotAction":"s3:*",WHERE}]}`},
	{"the old Version, no statements", "", `{"Version":"2008-10-17","Statement":[]}`},
	{"lists of actions and resources", "identity", `{"Statement":[{"Effect":"Allow","NotAction":["s3:*","iam:*"],"NotResource":["a","b"]}]}`},
	{"lists of principals", "trust", `{"Statement":[{"Effect":"Allow","Action":["sts:AssumeRole","sts:TagSession"],"Principal":{"AWS":["000000000000"],"Service":"ec2.amazonaws.com","Federated":["a","b"],"CanonicalUser":"c"}}]}`},
	{"every principal", "trust", `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"*"}]}`},
	{"condition values", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":{"Bool":{"a:b":true,"a:c":"false","a:d":[true,"false"]},"NumericLessThan":{"a:e":1.50,"a:f":"2","a:g":[3,"4"]},"StringEquals":{"a:h":[]}}}]}`},
	{"unknown condition operator", "", `{"Statement":[{"Effect":"Allow","Action":"s3:*",WHERE,"Condition":{"NoSuchOperator":{"a:b":"c"}}}]}`},
	{"URL-encoded", "", url.QueryEscape(`{"Statement":[{"Effect":"Allow","Action":"s3:*",`) + "WHERE" + url.QueryEscape(`}]}`)},
}

// documentPlaces puts a document in every place a policy can come from.
// label is how an error names the policy.
var documentPlaces = []struct {
	name, label string
	trust       bool
	put         func(t *testing.T, db *sql.DB, doc string)
}{
	{"attached", "policy " + acct + "policy/p", false, func(t *testing.T, db *sql.DB, doc string) { user(t, db, "u", managed(t, db, "p", doc)) }},
	{"inline", "policy inline:" + acct + "user/u:p", false, func(t *testing.T, db *sql.DB, doc string) {
		u := user(t, db, "u")
		exec(t, db, `UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineList(doc), u)
	}},
	{"group", "policy inline:" + acct + "group/g:p", false, func(t *testing.T, db *sql.DB, doc string) {
		g := group(t, db, "g")
		exec(t, db, `UPDATE iam_group SET inline_policies = ? WHERE arn = ?`, inlineList(doc), g)
		member(t, db, user(t, db, "u"), g)
	}},
	{"boundary", "boundary " + acct + "policy/p", false, func(t *testing.T, db *sql.DB, doc string) {
		setBoundary(t, db, "iam_user", user(t, db, "u"), managed(t, db, "p", doc))
	}},
	{"trust", acct + "role/r trust policy", true, func(t *testing.T, db *sql.DB, doc string) { serviceRole(t, db, "r", doc) }},
	{"version", "policy " + acct + "policy/p version v1", false, func(t *testing.T, db *sql.DB, doc string) {
		p := managed(t, db, "p", allow("s3:*", "*"))
		addVersion(t, db, p, "v1", false, doc)
		addVersion(t, db, p, "v2", true, allow("s3:*", "*"))
		user(t, db, "u", p)
	}},
}

// inlineList is an inline_policies column with one policy: the document as an
// object if it is JSON, as Steampipe stores it, else as text.
func inlineList(doc string) string {
	if !json.Valid([]byte(doc)) {
		b, _ := json.Marshal(doc)
		doc = string(b)
	}
	return `[{"PolicyName":"p","PolicyDocument":` + doc + `}]`
}

// filled puts what the place needs where the document says WHERE.
func filled(doc string, trust bool) string {
	where := `"Resource":"*"`
	if trust {
		where = `"Principal":"*"`
	}
	if strings.HasPrefix(doc, "%") {
		where = url.QueryEscape(where)
	}
	return strings.Replace(doc, "WHERE", where, -1)
}

func fits(only string, trust bool) bool { return only == "" || (only == "trust") == trust }

func TestBadDocumentsRefused(t *testing.T) {
	for _, c := range badDocuments {
		for _, p := range documentPlaces {
			if !fits(c.only, p.trust) {
				continue
			}
			t.Run(c.name+"/"+p.name, func(t *testing.T) {
				db := newDB(t)
				p.put(t, db, filled(c.doc, p.trust))
				_, err := Transform(context.Background(), db, Options{})
				var ce *transform.ContractError
				if !errors.As(err, &ce) || ce.Side != "input" {
					t.Fatalf("accepted, or not an input error: %v", err)
				}
				if len(ce.Violations) != 1 {
					t.Fatalf("want one fault, got %v", err)
				}
				v := ce.Violations[0]
				if v.Code != c.code || !strings.Contains(v.Message, p.label) || !strings.Contains(v.Message, c.key) {
					t.Errorf("want %s, %q and %q, got %+v", c.code, p.label, c.key, v)
				}
				if strings.Contains(c.doc, "Effect") && !strings.Contains(strings.ToLower(v.Message), "statement") {
					t.Errorf("doesn't name the statement: %s", v.Message)
				}
			})
		}
	}
}

func TestGoodDocumentsAccepted(t *testing.T) {
	for _, c := range goodDocuments {
		for _, p := range documentPlaces {
			if !fits(c.only, p.trust) {
				continue
			}
			t.Run(c.name+"/"+p.name, func(t *testing.T) {
				db := newDB(t)
				p.put(t, db, filled(c.doc, p.trust))
				run(t, db)
			})
		}
	}
}

// Condition is in the output as its text says: only the operators are sorted.
func TestConditionTextKept(t *testing.T) {
	db := newDB(t)
	user(t, db, "u", managed(t, db, "p", `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{"NumericLessThan":{"z:n":[1.50,"1e3"]},"Bool":{"z:b":true,"a:b":"é"}}}]}`))
	want := `"Condition":{"Bool":{"z:b":true,"a:b":"é"},"NumericLessThan":{"z:n":[1.50,"1e3"]}}`
	if got := string(readAll(t, run(t, db))); !strings.Contains(got, want) {
		t.Errorf("no %s in %s", want, got)
	}
}

// What parseDocument accepts, the rest of the package may rely on.
func FuzzParseDocument(f *testing.F) {
	for _, trust := range []bool{false, true} {
		for _, c := range badDocuments {
			f.Add(filled(c.doc, trust), trust)
		}
		for _, c := range goodDocuments {
			f.Add(filled(c.doc, trust), trust)
		}
	}
	f.Fuzz(func(t *testing.T, text string, trust bool) {
		d, faults := parseDocument("p", text, trust)
		if faults != nil {
			return
		}
		if d.Statement == nil {
			t.Error("no Statement")
		}
		for i, st := range d.Statement {
			if st.Effect != "Allow" && st.Effect != "Deny" {
				t.Errorf("statement %d: Effect %q", i, st.Effect)
			}
			if (len(st.Action) > 0) == (len(st.NotAction) > 0) {
				t.Errorf("statement %d: Action %q, NotAction %q", i, st.Action, st.NotAction)
			}
		}
	})
}

package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/transform"
)

// policiesOf returns identity.policies of each asset, as JSON values.
func policiesOf(t *testing.T, s *Snapshot) map[string]map[string]any {
	t.Helper()
	var obs struct {
		Assets []struct {
			ID         string
			Properties struct {
				Identity struct{ Policies map[string]any }
			}
		}
	}
	if err := json.Unmarshal(readAll(t, s), &obs); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, a := range obs.Assets {
		out[a.ID] = a.Properties.Identity.Policies
	}
	return out
}

func jsonValue(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The three lists hold every statement whole: every field, one value or a
// list, Effect spelled Allow or Deny, no other text changed. Policies are
// sorted, statements keep their order.
func TestPolicyListsAreComplete(t *testing.T) {
	db := newDB(t)
	exec(t, db, `INSERT INTO iam_policy VALUES (?, 'z', ?), (?, 'a', ?)`,
		acct+"policy/z", `{"Statement":[{"Sid":"Second","Effect":"Deny","NotAction":"IAM:Get*","NotResource":["arn:B","arn:a"],"Condition":{"StringEquals":{"aws:RequestedRegion":["b","a"]}}},{"Sid":"First","Effect":"Allow","Action":["s3:Z","s3:A"],"Resource":"*"}]}`,
		acct+"policy/a", `{"Statement":[]}`)
	exec(t, db, `INSERT INTO iam_group (arn, name, inline_policies, attached_policy_arns) VALUES (?, 'ops', ?, ?)`, acct+"group/ops",
		`[{"PolicyName":"y","PolicyDocument":{"Statement":{"Effect":"Allow","Action":"s3:Get*","Resource":"arn:aws:s3:::${aws:username}"}}}]`, `["`+acct+`policy/a"]`)
	exec(t, db, `INSERT INTO iam_user (arn, name, groups, inline_policies, attached_policy_arns) VALUES (?, 'u', ?, ?, ?)`, acct+"user/u",
		`[{"Arn":"`+acct+`group/ops"}]`,
		`[{"PolicyName":"n2","PolicyDocument":{"Statement":[]}},{"PolicyName":"n1","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"s3:List*","Resource":"*"}]}}]`,
		`["`+acct+`policy/z","`+acct+`policy/a"]`)
	exec(t, db, `INSERT INTO iam_role (arn, name) VALUES (?, 'r')`, acct+"role/r")
	s := run(t, db)
	if err := CheckOutput(context.Background(), db, readAll(t, s), nil); err != nil {
		t.Fatal(err)
	}
	got := policiesOf(t, s)
	want := jsonValue(t, `{"has_admin_access":false,
	 "attached_policies":[
	  {"arn":"arn:aws:iam::000000000000:policy/a","statements":[]},
	  {"arn":"arn:aws:iam::000000000000:policy/z","statements":[
	   {"Sid":"Second","Effect":"Deny","NotAction":["IAM:Get*"],"NotResource":["arn:B","arn:a"],"Condition":{"StringEquals":{"aws:RequestedRegion":["b","a"]}}},
	   {"Sid":"First","Effect":"Allow","Action":["s3:Z","s3:A"],"Resource":["*"]}]}],
	 "inline_policies":[
	  {"name":"n1","statements":[{"Effect":"Allow","Action":["s3:List*"],"Resource":["*"]}]},
	  {"name":"n2","statements":[]}],
	 "group_policies":[
	  {"group":"arn:aws:iam::000000000000:group/ops","name":"a","statements":[]},
	  {"group":"arn:aws:iam::000000000000:group/ops","name":"y","statements":[{"Effect":"Allow","Action":["s3:Get*"],"Resource":["arn:aws:s3:::${aws:username}"]}]}]}`)
	if !reflect.DeepEqual(any(got[acct+"user/u"]), want) {
		b, _ := json.MarshalIndent(got[acct+"user/u"], "", " ")
		t.Errorf("got %s", b)
	}
	empty := jsonValue(t, `{"has_admin_access":false,"attached_policies":[],"inline_policies":[],"group_policies":[]}`)
	if !reflect.DeepEqual(any(got[acct+"role/r"]), empty) {
		t.Errorf("role: got %v, want three empty lists", got[acct+"role/r"])
	}
	if a, b := readAll(t, s), readAll(t, run(t, db)); string(a) != string(b) {
		t.Error("two runs differ")
	}
}

// mixedAnswers is written by hand from testdata/mixed.sql.
var mixedAnswers = map[string]bool{
	"user/inline-allow": true, "user/group-attached-allow": true, "user/group-inline-allow": true,
	"user/group-deny": false, "user/other-access": false,
	"role/role-inline-allow": true, "role/role-no-access": false,
}

func TestMixedDatabase(t *testing.T) {
	db := newDB(t)
	sql, err := os.ReadFile("testdata/mixed.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, string(sql))
	s := run(t, db)
	if err := CheckOutput(context.Background(), db, readAll(t, s), nil); err != nil {
		t.Fatal(err)
	}
	if n := len(policiesOf(t, s)); n != len(mixedAnswers) {
		t.Errorf("%d principals, want %d", n, len(mixedAnswers))
	}
	for name, want := range mixedAnswers {
		if got := s.Evidence(acct+name, "create_access_key") != nil; got != want {
			t.Errorf("%s: create_access_key present = %v, want %v", name, got, want)
		}
	}
}

// CheckOutput finds a statement the output lost, repeated, changed or put
// under another list.
func TestCheckOutputComparesStatements(t *testing.T) {
	db := newDB(t)
	sql, _ := os.ReadFile("testdata/mixed.sql")
	exec(t, db, string(sql))
	good := string(readAll(t, run(t, db)))
	for name, edit := range map[string][2]string{
		"lost":       {`{"Action":["iam:Create*"],"Effect":"Allow","Resource":["arn:aws:iam::000000000000:user/*"]}`, ``},
		"repeated":   {`{"Action":["IAM:createaccesskey"],"Effect":"Allow","Resource":["*"]}`, `{"Action":["IAM:createaccesskey"],"Effect":"Allow","Resource":["*"]},{"Action":["IAM:createaccesskey"],"Effect":"Allow","Resource":["*"]}`},
		"case":       {`IAM:createaccesskey`, `iam:createaccesskey`},
		"field lost": {`"NotAction":["iam:*"]`, `"Action":["s3:*"]`},
		"list":       {`"inline_policies":[{"name":"own-keys"`, `"inline_policies":[],"other":[{"name":"own-keys"`},
		"policy":     {`"name":"deny-keys"`, `"name":"other"`},
	} {
		// field order in the output is the encoder's: compare through maps
		var doc any
		json.Unmarshal([]byte(good), &doc)
		sorted, _ := json.Marshal(doc)
		bad := strings.Replace(string(sorted), edit[0], edit[1], 1)
		if bad == string(sorted) {
			t.Fatalf("%s: edit did not apply", name)
		}
		err := CheckOutput(context.Background(), db, []byte(bad), nil)
		if transform.ExitCode(err) != transform.ExitInternal || !strings.Contains(err.Error(), "times, want") {
			t.Errorf("%s: want an output ContractError counting the statement, got %v", name, err)
		}
	}
}

// Steampipe reads one page of a user's groups, a user's inline policies and
// a group's inline policies: 100 entries may be a cut list. A group the
// snapshot lacks would silently lose its policies. Each is an input error.
func TestCutListsAndMissingGroupAreInputErrors(t *testing.T) {
	list := func(n int, item string) string {
		out := make([]string, n)
		for i := range out {
			out[i] = strings.ReplaceAll(item, "%d", fmt.Sprint(i))
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	inline := `{"PolicyName":"p%d","PolicyDocument":{"Statement":[]}}`
	for _, n := range []int{99, 100} {
		db := newDB(t)
		for i := range n {
			exec(t, db, `INSERT INTO iam_group (arn, name) VALUES (?, ?)`, fmt.Sprintf("%sgroup/g%d", acct, i), fmt.Sprintf("g%d", i))
		}
		exec(t, db, `INSERT INTO iam_group (arn, name, inline_policies) VALUES (?, 'big', ?)`, acct+"group/big", list(n, inline))
		exec(t, db, `INSERT INTO iam_user (arn, name, groups) VALUES (?, 'g', ?)`, acct+"user/g", list(n, `{"Arn":"`+acct+`group/g%d"}`))
		exec(t, db, `INSERT INTO iam_user (arn, name, inline_policies) VALUES (?, 'i', ?)`, acct+"user/i", list(n, inline))
		exec(t, db, `INSERT INTO iam_role (arn, name, inline_policies) VALUES (?, 'r', ?)`, acct+"role/r", list(n, inline)) // every page is read
		for i := range n {
			exec(t, db, `INSERT INTO iam_policy (arn, name, policy) VALUES (?, ?, '{"Statement":[]}')`, fmt.Sprintf("%spolicy/p%d", acct, i), fmt.Sprintf("p%d", i))
		}
		attached := list(n, `"`+acct+`policy/p%d"`)
		exec(t, db, `INSERT INTO iam_group (arn, name, attached_policy_arns) VALUES (?, 'att', ?)`, acct+"group/att", attached)
		exec(t, db, `INSERT INTO iam_user (arn, name, attached_policy_arns) VALUES (?, 'a', ?)`, acct+"user/a", attached)
		exec(t, db, `INSERT INTO iam_role (arn, name, attached_policy_arns) VALUES (?, 'ra', ?)`, acct+"role/ra", attached) // every page is read
		_, err := Transform(context.Background(), db, Options{})
		if n == 99 {
			if err != nil {
				t.Errorf("99 entries: %v", err)
			}
			continue
		}
		var ce *transform.ContractError
		if !errors.As(err, &ce) || ce.Side != "input" || len(ce.Violations) != 5 {
			t.Fatalf("100 entries: want an input error with 5 violations, got %v", err)
		}
		for i, want := range []string{"group/att attached_policy_arns", "group/big inline_policies", "user/a attached_policy_arns", "user/g groups", "user/i inline_policies"} {
			if v := ce.Violations[i]; v.Code != codeListMayBeCut || !strings.Contains(v.Message, want) {
				t.Errorf("violation %d = %+v, want %s", i, v, want)
			}
		}
	}

	db := newDB(t)
	exec(t, db, `INSERT INTO iam_user (arn, name, groups) VALUES (?, 'u', ?)`, acct+"user/u", `[{"Arn":"`+acct+`group/gone"}]`)
	_, err := Transform(context.Background(), db, Options{})
	var ce *transform.ContractError
	if !errors.As(err, &ce) || ce.Side != "input" || ce.Violations[0].Code != codeGroupNotInInput ||
		!strings.Contains(err.Error(), "user/u") || !strings.Contains(err.Error(), "group/gone") {
		t.Fatalf("want an input error naming the user and the group, got %v", err)
	}
}

// The schema declares the three lists, closed and required. has_admin_access may be left out.
func TestSchemaDeclaresPolicyLists(t *testing.T) {
	var s struct {
		Defs map[string]struct {
			AdditionalProperties *bool
			Required             []string
			Properties           map[string]json.RawMessage
		} `json:"$defs"`
	}
	if err := json.Unmarshal(transform.PipelineSchema, &s); err != nil {
		t.Fatal(err)
	}
	p := s.Defs["Policies"]
	slices.Sort(p.Required)
	if !slices.Equal(p.Required, []string{"attached_policies", "group_policies", "inline_policies"}) {
		t.Errorf("Policies requires %v", p.Required)
	}
	for _, name := range []string{"Policies", "PolicyStatement"} {
		if a := s.Defs[name].AdditionalProperties; a == nil || *a {
			t.Errorf("%s is not closed", name)
		}
	}
}

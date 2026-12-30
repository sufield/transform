package iam

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/transform"
)

// The schema's IamSnapshot names exactly the catalog's fields, so a path
// cannot be produced and undeclared, or declared and never produced.
func TestSchemaListsEveryPath(t *testing.T) {
	var s struct {
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	if err := json.Unmarshal(transform.PipelineSchema, &s); err != nil {
		t.Fatal(err)
	}
	var snap struct {
		Properties struct {
			Assets struct {
				Items struct {
					Properties struct {
						Properties struct {
							Properties struct {
								Identity struct {
									Properties struct {
										Escalation struct {
											Required []string `json:"required"`
										} `json:"escalation"`
									} `json:"properties"`
								} `json:"identity"`
							} `json:"properties"`
						} `json:"properties"`
					} `json:"properties"`
				} `json:"items"`
			} `json:"assets"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(s.Defs["IamSnapshot"], &snap); err != nil {
		t.Fatal(err)
	}
	got := snap.Properties.Assets.Items.Properties.Properties.Properties.Identity.Properties.Escalation.Required
	slices.Sort(got)
	paths, _ := Paths()
	if want := Fields(paths); !slices.Equal(got, want) {
		t.Errorf("schema escalation fields = %v\nwant (paths.json) %v", got, want)
	}
}

// An admin gets every path closed rather than none, so nothing is omitted.
func TestEveryAssetHasEveryPath(t *testing.T) {
	db := newDB(t)
	user(t, db, "admin", managed(t, db, "all", allow("*", "*")))
	user(t, db, "plain")
	s := run(t, db)
	ctx := context.Background()
	if err := CheckOutput(ctx, db, readAll(t, s), nil); err != nil {
		t.Fatal(err)
	}
	paths, _ := Paths()
	if err := CheckOutput(ctx, db, readAll(t, s), paths); err != nil {
		t.Fatalf("every asset must carry every path: %v", err)
	}
}

func TestCheckOutputFindsMissingAndDuplicates(t *testing.T) {
	db := newDB(t)
	user(t, db, "a")
	user(t, db, "b")
	snap := []byte(`{"assets":[
		{"id":"arn:aws:iam::000000000000:user/a","properties":{"identity":{"escalation":{"create_access_key":{"present":false}}}}},
		{"id":"arn:aws:iam::000000000000:user/a","properties":{"identity":{"escalation":{}}}},
		{"id":"arn:aws:iam::000000000000:user/ghost","properties":{"identity":{"escalation":{"create_access_key":{"present":false}}}}}]}`)
	err := CheckOutput(context.Background(), db, snap, []Path{{Field: "create_access_key"}})
	var ce *transform.ContractError
	if !errors.As(err, &ce) || ce.Side != "output" || transform.ExitCode(err) != transform.ExitInternal {
		t.Fatalf("want an output ContractError, got %v", err)
	}
	msg := err.Error()
	for _, want := range []string{"user/a appears 2 times", "user/b appears 0 times", "user/ghost is not a captured user or role", "/assets/1/properties/identity/escalation", "create_access_key missing"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in %s", want, msg)
		}
	}
}

// Transform normalizes URL-encoded documents, as IAM APIs return them.
func TestURLEncodedDocument(t *testing.T) {
	db := newDB(t)
	enc := "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22iam%3ACreateAccessKey%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D"
	u := user(t, db, "u", managed(t, db, "keys", enc))
	strong(t, db, user(t, db, "victim"))
	if run(t, db).Evidence(u, "create_access_key") == nil {
		t.Error("URL-encoded policy was not decoded")
	}
}

// A policy the snapshot lacks is the capture's fault: an input error.
func TestMissingPolicyIsInputError(t *testing.T) {
	db := newDB(t)
	user(t, db, "u", acct+"policy/absent")
	_, err := Transform(context.Background(), db, Options{})
	if transform.ExitCode(err) != transform.ExitInputError {
		t.Fatalf("want an input ContractError (exit 2), got %v", err)
	}
}

// Every bad input row is reported, not only the first: one missing policy
// and one unparsable document give one input error with both.
func TestEveryInputFaultIsReported(t *testing.T) {
	db := newDB(t)
	user(t, db, "u", acct+"policy/absent")
	user(t, db, "v", managed(t, db, "broken", "{not json"))
	_, err := Transform(context.Background(), db, Options{})
	var ce *transform.ContractError
	if !errors.As(err, &ce) || transform.ExitCode(err) != transform.ExitInputError {
		t.Fatalf("want an input ContractError, got %v", err)
	}
	if len(ce.Violations) != 2 {
		t.Fatalf("want 2 violations, got %d: %v", len(ce.Violations), err)
	}
	for _, want := range []string{"policy/absent not in snapshot", "policy/broken"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

// A path whose target has no resolver is an error naming principal and
// path, never an omitted field.
func TestUnknownTargetIsOutputError(t *testing.T) {
	db := newDB(t)
	user(t, db, "u")
	_, err := Transform(context.Background(), db, Options{Paths: []Path{{PathfindingID: "x-1", Field: "f", Target: "nowhere"}}})
	if transform.ExitCode(err) != transform.ExitInternal || !strings.Contains(err.Error(), "user/u: path x-1") {
		t.Fatalf("want an output ContractError naming principal and path, got %v", err)
	}
}

func readAll(t *testing.T, s *Snapshot) []byte {
	t.Helper()
	r, err := s.Reader()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return []byte(b.String())
}

// The statement rules and the default-version rule: each broken rule is
// one violation with its code, all in one input error.
func TestStatementAndVersionRules(t *testing.T) {
	db := newDB(t)
	bad := `{"Statement":[{"Effect":"Maybe","Action":"iam:CreateAccessKey","Resource":"*"},{"Effect":"Allow","Resource":"*"},{"Effect":"Allow","Action":"s3:GetObject"}]}`
	user(t, db, "u", managed(t, db, "bad", bad))
	serviceRole(t, db, "r", `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole"}]}`)
	pol := managed(t, db, "versioned", allow("*", "*"))
	addVersion(t, db, pol, "v1", false, allow("*", "*"))
	_, err := Transform(context.Background(), db, Options{})
	var ce *transform.ContractError
	if !errors.As(err, &ce) || transform.ExitCode(err) != transform.ExitInputError {
		t.Fatalf("want an input ContractError, got %v", err)
	}
	var codes []string
	for _, v := range ce.Violations {
		codes = append(codes, v.Code)
	}
	slices.Sort(codes)
	want := []string{codeDefaultMissing, codeStatementEffect, codeStatementNoAction, codeStatementNoPrincipal, codeStatementNoResource}
	if !slices.Equal(codes, want) {
		t.Fatalf("codes %v, want %v: %v", codes, want, err)
	}
}

// A trust policy needs no Resource, and NotPrincipal counts as a principal.
func TestTrustPolicyRules(t *testing.T) {
	db := newDB(t)
	serviceRole(t, db, "r", `{"Statement":[{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"sts:AssumeRole"}]}`)
	if _, err := Transform(context.Background(), db, Options{}); err != nil {
		t.Fatal(err)
	}
}

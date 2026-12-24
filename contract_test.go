package transform

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestViolationsErr(t *testing.T) {
	var v Violations
	if v.Err("input", "C") != nil {
		t.Fatal("no faults must give a nil error")
	}
	v.Add("E_B", "b")
	v.Add("E_A", "z")
	err := v.Err("input", "C")
	var ce *ContractError
	if !errors.As(err, &ce) || ExitCode(err) != ExitInputError || ce.Violations[0].Code != "E_A" {
		t.Fatalf("want an input ContractError sorted by code, got %v", err)
	}
	if !strings.Contains(err.Error(), "z (E_A)") {
		t.Fatalf("the message must name the code: %v", err)
	}
	if ExitCode(Errorf("output", "C", "", "x")) != ExitInternal || ExitCode(errors.New("x")) != 0 {
		t.Fatal("exit codes: output is 4, a plain error 0")
	}
}

func TestObservationEnvelope(t *testing.T) {
	r, err := Observation("2026-01-01T00:00:00Z", GeneratedBy{Tool: "t"}, []Asset{{ID: "a", Type: "x", Vendor: "aws", Properties: map[string]any{}}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["schema_version"] != "obs.v0.1" || doc["source"] != "deployed" {
		t.Fatalf("envelope: %s", b)
	}
	if gen := doc["generated_by"].(map[string]any); len(gen) != 1 || gen["tool"] != "t" {
		t.Fatalf("generated_by must omit empty keys: %v", gen)
	}
}

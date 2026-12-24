// Package transform holds what every service transform shares: the stage
// contracts, contract errors and the obs.v0.1 envelope. Each service lives
// in its own subpackage (iam/) and imports this one, never the reverse.
package transform

import (
	_ "embed"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// PipelineSchema is the stage contracts (JSON Schema 2020-12,
// urn:privesc:schema:pipeline:v0.1): CaptureConfig, CapturedIAM,
// IamSnapshot and ContractError under $defs. This package only ships it;
// a caller with a JSON Schema validator checks the bytes against it.
//
//go:embed pipeline.schema.json
var PipelineSchema []byte

// Exit codes, Stave's own: a broken input is the upstream stage's bug, a
// broken output this stage's.
const (
	ExitInputError = 2
	ExitInternal   = 4
)

// ContractError is a stage contract broken on one side. Side "input" means
// the producer upstream must fix it, "output" this stage. Its JSON form is
// the ContractError schema.
type ContractError struct {
	Stage      string      `json:"stage"`
	Side       string      `json:"side"`
	Contract   string      `json:"contract"`
	Violations []Violation `json:"violations"`
}

// Violation is one bad value: a JSON Pointer into the checked document
// ("" when the fault is not tied to one value) and what is wrong.
type Violation struct {
	Pointer string `json:"pointer"`
	Message string `json:"message"`
}

func (e *ContractError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s broke %s", e.Stage, e.Side, e.Contract)
	for _, v := range e.Violations {
		if v.Pointer != "" {
			fmt.Fprintf(&b, "; %s: %s", v.Pointer, v.Message)
		} else {
			fmt.Fprintf(&b, "; %s", v.Message)
		}
	}
	return b.String()
}

// ExitCode maps an error to the stage exit code: 2 for an input contract,
// 4 for an output contract, 0 when err is not a ContractError.
func ExitCode(err error) int {
	var ce *ContractError
	if !errors.As(err, &ce) {
		return 0
	}
	if ce.Side == "input" {
		return ExitInputError
	}
	return ExitInternal
}

// Violations collects faults so all of them are reported at once.
type Violations []Violation

// Add records one fault that is not tied to a single value.
func (v *Violations) Add(format string, a ...any) {
	*v = append(*v, Violation{Message: fmt.Sprintf(format, a...)})
}

// Err is nil when nothing was collected, else one ContractError of this
// stage listing every fault, sorted. side is "input" or "output".
func (v Violations) Err(side, contract string) error {
	if len(v) == 0 {
		return nil
	}
	sort.Slice(v, func(i, j int) bool { return v[i].Pointer+v[i].Message < v[j].Pointer+v[j].Message })
	return &ContractError{Stage: "transform", Side: side, Contract: contract, Violations: v}
}

// Errorf is a ContractError with a single fault.
func Errorf(side, contract, format string, a ...any) error {
	var v Violations
	v.Add(format, a...)
	return v.Err(side, contract)
}

package transform

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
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

func inputError(format string, a ...any) error {
	return &ContractError{Stage: "transform", Side: "input", Contract: "CapturedIAM",
		Violations: []Violation{{Message: fmt.Sprintf(format, a...)}}}
}

func outputError(format string, a ...any) error {
	return &ContractError{Stage: "transform", Side: "output", Contract: "IamSnapshot",
		Violations: []Violation{{Message: fmt.Sprintf(format, a...)}}}
}

// Captured exports the snapshot tables as one CapturedIAM document: a
// faithful copy, row by row, nulls included. Columns that hold JSON text
// are embedded as JSON values (text that is not JSON stays a string, for
// the schema to reject). Rows are ordered by ARN so the bytes are stable.
func Captured(ctx context.Context, db *sql.DB) ([]byte, error) {
	doc := map[string][]map[string]any{}
	for table, cols := range Tables {
		quoted := make([]string, len(cols))
		for i, c := range cols {
			quoted[i] = `"` + c + `"`
		}
		order := ""
		if table != "_snapshot_meta" {
			order = " ORDER BY " + strings.Join(quoted[:2], ", ") // arn, name or policy_arn, version_id
		}
		rows, err := db.QueryContext(ctx, `SELECT `+strings.Join(quoted, ", ")+` FROM `+table+order)
		if err != nil {
			return nil, inputError("table %s: %v", table, err)
		}
		vals := make([]any, len(cols))
		for i := range vals {
			vals[i] = new(any)
		}
		doc[table] = []map[string]any{}
		for rows.Next() {
			if err := rows.Scan(vals...); err != nil {
				rows.Close()
				return nil, err
			}
			row := map[string]any{}
			for i, c := range cols {
				row[c] = cell(*(vals[i].(*any)), jsonColumns[c])
			}
			doc[table] = append(doc[table], row)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return json.Marshal(doc)
}

// jsonColumns hold JSON text in the snapshot.
var jsonColumns = map[string]bool{"groups": true, "inline_policies": true, "attached_policy_arns": true, "assume_role_policy": true, "policy": true, "document": true}

func cell(v any, isJSON bool) any {
	if b, ok := v.([]byte); ok {
		v = string(b)
	}
	s, ok := v.(string)
	if !ok || !isJSON {
		return v // nil, int64, or plain text
	}
	var j any
	if json.Unmarshal([]byte(s), &j) == nil {
		return j
	}
	return s
}

// violations collects input faults so all of them are reported at once.
type violations []Violation

func (v *violations) add(format string, a ...any) {
	*v = append(*v, Violation{Message: fmt.Sprintf(format, a...)})
}

// input is nil when nothing was collected, else one input ContractError
// listing every fault, sorted.
func (v violations) input() error {
	if len(v) == 0 {
		return nil
	}
	sort.Slice(v, func(i, j int) bool { return v[i].Pointer+v[i].Message < v[j].Pointer+v[j].Message })
	return &ContractError{Stage: "transform", Side: "input", Contract: "CapturedIAM", Violations: v}
}

// principalCountsSQL compares the captured users and roles with the
// snapshot's asset IDs (bound as the snapshot JSON): each captured
// principal that is not there exactly once, and each asset that is not a
// captured principal (count -1).
const principalCountsSQL = `
WITH want(arn) AS (SELECT arn FROM iam_user UNION ALL SELECT arn FROM iam_role),
     got(arn) AS (SELECT json_extract(value, '$.id') FROM json_each(?, '$.assets'))
SELECT arn, n FROM (SELECT w.arn, (SELECT count(*) FROM got WHERE got.arn = w.arn) AS n FROM want w) WHERE n <> 1
UNION ALL
SELECT DISTINCT arn, -1 FROM got WHERE arn NOT IN (SELECT arn FROM want)`

// CheckOutput runs the checks a schema cannot express on an IamSnapshot
// made from db: every captured user and role appears exactly once (compared
// in SQL), and every asset has every path field of the catalog. It returns
// an output ContractError naming each fault.
func CheckOutput(ctx context.Context, db *sql.DB, snapshot []byte, paths []Path) error {
	var out struct {
		Assets []struct {
			ID         string `json:"id"`
			Properties struct {
				Identity struct {
					Escalation map[string]json.RawMessage `json:"escalation"`
				} `json:"identity"`
			} `json:"properties"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(snapshot, &out); err != nil {
		return outputError("IamSnapshot: %v", err)
	}
	var v []Violation
	for i, a := range out.Assets {
		for _, f := range Fields(paths) {
			if _, ok := a.Properties.Identity.Escalation[f]; !ok {
				v = append(v, Violation{Pointer: fmt.Sprintf("/assets/%d/properties/identity/escalation", i), Message: a.ID + ": path " + f + " missing"})
			}
		}
	}
	rows, err := db.QueryContext(ctx, principalCountsSQL, string(snapshot))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var arn string
		var n int
		if err := rows.Scan(&arn, &n); err != nil {
			return err
		}
		if n < 0 {
			v = append(v, Violation{Message: arn + " is not a captured user or role"})
		} else {
			v = append(v, Violation{Message: fmt.Sprintf("%s appears %d times, want exactly once", arn, n)})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(v) == 0 {
		return nil
	}
	sort.Slice(v, func(i, j int) bool { return v[i].Pointer+v[i].Message < v[j].Pointer+v[j].Message })
	return &ContractError{Stage: "transform", Side: "output", Contract: "IamSnapshot", Violations: v}
}

// Fields lists every escalation field the catalog produces, sorted.
func Fields(paths []Path) []string {
	set := map[string]bool{}
	for _, p := range paths {
		set[p.Field] = true
		if p.Also != nil && p.Also.Field != "" {
			set[p.Also.Field] = true
		}
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

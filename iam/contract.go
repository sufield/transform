package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/sufield/transform"
)

// Input error codes, as the spec's validation rules name them.
const (
	codeInputShape           = "E_INPUT_SHAPE"
	codePolicyNotInInput     = "E_POLICY_NOT_IN_INPUT"
	codeDocumentInvalid      = "E_POLICY_DOCUMENT_INVALID"
	codeStatementEffect      = "E_STATEMENT_EFFECT"
	codeStatementNoAction    = "E_STATEMENT_NO_ACTION"
	codeStatementNoResource  = "E_STATEMENT_NO_RESOURCE"
	codeStatementNoPrincipal = "E_STATEMENT_NO_PRINCIPAL"
	codeDefaultMissing       = "E_DEFAULT_VERSION_MISSING"
)

// The IAM stage contracts, as named in transform.PipelineSchema.
const (
	inputContract  = "CapturedIAM"
	outputContract = "IamSnapshot"
)

func inputError(code, format string, a ...any) error {
	return transform.Errorf("input", inputContract, code, format, a...)
}

func outputError(format string, a ...any) error {
	return transform.Errorf("output", outputContract, "", format, a...)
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
			return nil, inputError(codeInputShape, "table %s: %v", table, err)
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
	var v transform.Violations
	for i, a := range out.Assets {
		for _, f := range Fields(paths) {
			if _, ok := a.Properties.Identity.Escalation[f]; !ok {
				v = append(v, transform.Violation{Pointer: fmt.Sprintf("/assets/%d/properties/identity/escalation", i), Message: a.ID + ": path " + f + " missing"})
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
			v = append(v, transform.Violation{Message: arn + " is not a captured user or role"})
		} else {
			v = append(v, transform.Violation{Message: fmt.Sprintf("%s appears %d times, want exactly once", arn, n)})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return v.Err("output", outputContract)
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

package lambda

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"

	"github.com/sufield/transform"
)

// PipelineSchema is this package's stage contracts (JSON Schema 2020-12):
// CapturedLambda and LambdaSnapshot under $defs. A caller with a JSON Schema
// validator checks the bytes against it.
//
//go:embed pipeline.schema.json
var PipelineSchema []byte

// The Lambda stage contracts, as named in PipelineSchema.
const (
	inputContract  = "CapturedLambda"
	outputContract = "LambdaSnapshot"
)

//go:embed captured.sql
var capturedSQL string

//go:embed check_output.sql
var checkOutputSQL string

// Captured exports the snapshot tables as one CapturedLambda document: a
// faithful copy, row by row, ordered by ARN so the bytes are stable.
func Captured(ctx context.Context, db *sql.DB) ([]byte, error) {
	var doc []byte
	if err := db.QueryRowContext(ctx, capturedSQL).Scan(&doc); err != nil {
		return nil, transform.Errorf("input", inputContract, "E_INPUT_SHAPE", "%v", err)
	}
	return doc, nil
}

// CheckOutput runs the check a schema cannot express on an LambdaSnapshot made
// from db: every function appears exactly once, and nothing else does. It returns
// an output ContractError naming each fault.
func CheckOutput(ctx context.Context, db *sql.DB, snapshot []byte) error {
	if !json.Valid(snapshot) {
		return transform.Errorf("output", outputContract, "", "not JSON")
	}
	rows, err := db.QueryContext(ctx, checkOutputSQL, string(snapshot))
	if err != nil {
		return err
	}
	defer rows.Close()
	var v transform.Violations
	for rows.Next() {
		var message string
		if err := rows.Scan(&message); err != nil {
			return err
		}
		v.Add("", "%s", message)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return v.Err("output", outputContract)
}

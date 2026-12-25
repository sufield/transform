package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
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
	codeGroupNotInInput      = "E_GROUP_NOT_IN_INPUT"
	codeListMayBeCut         = "E_LIST_MAY_BE_CUT"
	codeSourceUnknown        = "E_SOURCE_UNKNOWN"
	codeCaptureIncomplete    = "E_CAPTURE_INCOMPLETE"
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
		if table == "_snapshot_meta" {
			have, err := columns(ctx, db, table)
			if err != nil {
				return nil, err
			}
			for _, c := range metaOptional {
				if have[c] {
					cols = append(slices.Clip(cols), c)
				}
			}
		}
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

// applyingPoliciesSQL lists, for each principal, every policy document that
// applies to it and the output list it belongs in. It is written apart from
// policiesSQL (iam.go) so that a policy lost there is found here.
const applyingPoliciesSQL = `
WITH holder(principal, grp, inline, attached) AS (
  SELECT arn, '', inline_policies, attached_policy_arns FROM iam_user
  UNION ALL SELECT arn, '', inline_policies, attached_policy_arns FROM iam_role
  UNION ALL SELECT u.arn, gr.arn, gr.inline_policies, gr.attached_policy_arns
    FROM iam_group gr, iam_user u
   WHERE gr.arn IN (SELECT json_extract(value, '$.Arn') FROM json_each(u.groups)))
SELECT principal, CASE grp WHEN '' THEN 'inline_policies' ELSE 'group_policies' END, grp,
       json_extract(value, '$.PolicyName'), json_extract(value, '$.PolicyDocument')
  FROM holder, json_each(inline) WHERE type = 'object'
UNION ALL
SELECT principal, CASE grp WHEN '' THEN 'attached_policies' ELSE 'group_policies' END, grp,
       CASE grp WHEN '' THEN pol.arn ELSE pol.name END, pol.policy
  FROM holder, json_each(attached) a JOIN iam_policy pol ON pol.arn = a.value`

// canonicalStatement is a statement's JSON with one spelling: its known
// fields, list fields as lists, Effect as Allow or Deny. It reads plain maps,
// not the statement type, so a field the type loses still counts.
func canonicalStatement(raw any) string {
	in, _ := raw.(map[string]any)
	out := map[string]any{}
	for key, v := range in {
		for _, known := range []string{"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"} {
			if !strings.EqualFold(key, known) {
				continue
			}
			s, isString := v.(string)
			switch {
			case v == nil || v == "":
				continue
			case known == "Effect" && strings.EqualFold(s, "Allow"):
				v = "Allow"
			case known == "Effect" && strings.EqualFold(s, "Deny"):
				v = "Deny"
			case known != "Effect" && known != "Sid" && isString:
				v = []any{s}
			}
			if l, ok := v.([]any); ok && len(l) == 0 {
				continue
			}
			if m, ok := v.(map[string]any); ok && len(m) == 0 {
				continue
			}
			out[known] = v
		}
	}
	b, _ := json.Marshal(out) // maps of decoded JSON do not fail
	return string(b)
}

// policiesOut is identity.policies in an IamSnapshot.
type policiesOut struct {
	Attached []policyOut `json:"attached_policies"`
	Inline   []policyOut `json:"inline_policies"`
	Group    []policyOut `json:"group_policies"`
}

type policyOut struct {
	ARN        string `json:"arn"`
	Name       string `json:"name"`
	Group      string `json:"group"`
	Statements []any  `json:"statements"`
}

// checkStatementCounts compares, per principal, list and policy, how often
// each input statement applies with how often the output carries it.
func checkStatementCounts(ctx context.Context, db *sql.DB, got map[string]policiesOut, v *transform.Violations) error {
	diff := map[string][2]int{} // "principal list policy statement" -> want, got
	count := func(side int, principal, list, group, id string, stmt any) {
		k := strings.TrimSpace(principal+" "+list+" "+group) + " " + id + " statement " + canonicalStatement(stmt)
		n := diff[k]
		n[side]++
		diff[k] = n
	}
	err := query(ctx, db, applyingPoliciesSQL, func(c []sql.NullString) error {
		text := c[4].String
		if strings.HasPrefix(strings.TrimSpace(text), "%") {
			dec, err := url.QueryUnescape(text)
			if err != nil {
				return err
			}
			text = dec
		}
		var doc struct{ Statement any }
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return err
		}
		stmts, isList := doc.Statement.([]any)
		if !isList && doc.Statement != nil {
			stmts = []any{doc.Statement}
		}
		for _, s := range stmts {
			count(0, c[0].String, c[1].String, c[2].String, c[3].String, s)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for principal, p := range got {
		for list, pols := range map[string][]policyOut{"attached_policies": p.Attached, "inline_policies": p.Inline, "group_policies": p.Group} {
			for _, pol := range pols {
				for _, s := range pol.Statements {
					count(1, principal, list, pol.Group, pol.ARN+pol.Name, s)
				}
			}
		}
	}
	for k, n := range diff {
		if n[0] != n[1] {
			*v = append(*v, transform.Violation{Message: fmt.Sprintf("%s appears %d times, want %d", k, n[1], n[0])})
		}
	}
	return nil
}

// CheckOutput runs the checks a schema cannot express on an IamSnapshot
// made from db: every captured user and role appears exactly once (compared
// in SQL), every asset has every path field of the catalog, and every policy
// statement appears exactly as many times as it applies. It returns an
// output ContractError naming each fault.
func CheckOutput(ctx context.Context, db *sql.DB, snapshot []byte, paths []Path) error {
	var out struct {
		Assets []struct {
			ID         string `json:"id"`
			Properties struct {
				Identity struct {
					Escalation map[string]json.RawMessage `json:"escalation"`
					Policies   policiesOut                `json:"policies"`
				} `json:"identity"`
			} `json:"properties"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(snapshot, &out); err != nil {
		return outputError("IamSnapshot: %v", err)
	}
	var v transform.Violations
	policies := map[string]policiesOut{}
	for i, a := range out.Assets {
		policies[a.ID] = a.Properties.Identity.Policies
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
	if err := checkStatementCounts(ctx, db, policies, &v); err != nil {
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

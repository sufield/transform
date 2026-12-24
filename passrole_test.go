package transform

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
)

func serviceRole(t *testing.T, db *sql.DB, name, trust string) string {
	arn := acct + "role/" + name
	exec(t, db, `INSERT INTO iam_role (arn, name, assume_role_policy) VALUES (?, ?, ?)`, arn, name, trust)
	return arn
}

func trusts(service string) string {
	return `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":` + service + `}}]}`
}

const lambdaPassRole = `{"Statement":[{"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction","lambda:InvokeFunction"],"Resource":"*"}]}`

func TestPassRoleReachesOnlyRolesTrustingTheService(t *testing.T) {
	db := newDB(t)
	fn := serviceRole(t, db, "fn", trusts(`["glue.amazonaws.com","lambda.amazonaws.com"]`))
	serviceRole(t, db, "ec2", trusts(`"ec2.amazonaws.com"`))
	serviceRole(t, db, "human", `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+acct+`user/u"}}]}`)
	u := user(t, db, "u", managed(t, db, "p15", lambdaPassRole))
	s := run(t, db)
	if got := targets(t, s, u, "passrole_createfunction"); !slices.Equal(got, []string{fn}) {
		t.Errorf("targets = %v, want only the role trusting lambda", got)
	}
	if s.Evidence(u, "passrole_runinstances") != nil {
		t.Error("no ec2:RunInstances, yet passrole_runinstances is open")
	}
}

func TestPassRoleNeedsEveryAction(t *testing.T) {
	db := newDB(t)
	serviceRole(t, db, "fn", trusts(`"lambda.amazonaws.com"`))
	// lambda-001 needs lambda:InvokeFunction too; lambda-002 needs CreateEventSourceMapping
	u := user(t, db, "u", managed(t, db, "p", `{"Statement":[{"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction"],"Resource":"*"}]}`))
	if g := run(t, db).Evidence(u, "passrole_createfunction"); g != nil {
		t.Fatalf("grants = %+v, want none without an invoke vector", g)
	}
}

func TestPassRoleLatentWhenNoRoleTrustsTheService(t *testing.T) {
	db := newDB(t)
	serviceRole(t, db, "human", `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+acct+`user/u"}}]}`)
	u := user(t, db, "u", managed(t, db, "p15", lambdaPassRole))
	scoped := user(t, db, "scoped", managed(t, db, "p", `{"Statement":[{"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction","lambda:InvokeFunction"],"Resource":"`+acct+`role/human"}]}`))
	s := run(t, db)
	var latent string
	for _, g := range s.Evidence(u, "passrole_createfunction") {
		latent += g.Latent
	}
	if !strings.Contains(latent, "lambda.amazonaws.com") {
		t.Errorf("want a latent grant naming lambda.amazonaws.com, got %+v", s.Evidence(u, "passrole_createfunction"))
	}
	if s.Evidence(scoped, "passrole_createfunction") != nil {
		t.Error("PassRole scoped to a role that does not trust lambda is not a capability")
	}
}

package transform

import (
	"strings"
	"testing"
)

func latentOf(t *testing.T, s *Snapshot, asset, field string) string {
	t.Helper()
	var out []string
	for _, g := range s.Evidence(asset, field) {
		if len(g.Targets) > 0 {
			t.Errorf("%s: service resources are not captured, yet targets = %v", field, g.Targets)
		}
		out = append(out, g.Latent)
	}
	return strings.Join(out, "|")
}

func TestTakeoverIsLatentOnServiceResources(t *testing.T) {
	db := newDB(t)
	any := user(t, db, "any", managed(t, db, "any", allow("lambda:UpdateFunctionCode", "*")))
	prefix := user(t, db, "prefix", managed(t, db, "prefix", allow("lambda:UpdateFunctionCode", "arn:aws:lambda:us-east-1:000000000000:function:prod-*")))
	s3 := user(t, db, "s3", managed(t, db, "s3", allow("lambda:UpdateFunctionCode", "arn:aws:s3:::bucket")))
	excluded := user(t, db, "excluded", managed(t, db, "excluded", `{"Statement":[{"Effect":"Allow","Action":"lambda:UpdateFunctionCode","NotResource":"arn:aws:lambda:*"}]}`))
	s := run(t, db)
	for _, u := range []string{any, prefix} {
		if l := latentOf(t, s, u, "editlambda"); !strings.Contains(l, "Lambda functions") {
			t.Errorf("%s: latent = %q, want it to name Lambda functions", u, l)
		}
	}
	for _, u := range []string{s3, excluded} {
		if s.Evidence(u, "editlambda") != nil {
			t.Errorf("%s reaches no Lambda function, yet editlambda is open", u)
		}
	}
}

func TestTakeoverNeedsEveryAction(t *testing.T) {
	db := newDB(t)
	// ec2instanceconnect-003 needs ec2:DescribeInstances to find a target
	only := user(t, db, "only", managed(t, db, "only", allow("ec2-instance-connect:SendSSHPublicKey", "*")))
	both := user(t, db, "both", managed(t, db, "both", `{"Statement":[{"Effect":"Allow","Action":["ec2-instance-connect:SendSSHPublicKey","ec2:DescribeInstances"],"Resource":"*"}]}`))
	s := run(t, db)
	if s.Evidence(only, "send_ssh_public_key") != nil {
		t.Error("SendSSHPublicKey without DescribeInstances is open")
	}
	if l := latentOf(t, s, both, "send_ssh_public_key"); !strings.Contains(l, "EC2 instances") {
		t.Errorf("latent = %q, want EC2 instances", l)
	}
}

func TestCouldReachType(t *testing.T) {
	for _, c := range []struct {
		pattern, prefix string
		want            bool
	}{
		{"*", "arn:aws:lambda:", true},
		{"arn:aws:lambda:*", "arn:aws:lambda:", true},
		{"arn:aws:lambda:us-east-1:1:function:x", "arn:aws:lambda:", true},
		{"arn:aws:*:*:*:function:x", "arn:aws:lambda:", true},
		{"arn:aws:la?bda:*", "arn:aws:lambda:", true},
		{"arn:aws:s3:::b", "arn:aws:lambda:", false},
		{"arn:aws:lam", "arn:aws:lambda:", false},
	} {
		if got := couldReachType(c.pattern, c.prefix); got != c.want {
			t.Errorf("couldReachType(%q, %q) = %v", c.pattern, c.prefix, got)
		}
	}
}

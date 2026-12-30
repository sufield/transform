package iam

import (
	"context"
	"database/sql"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// samePathsElsewhere moves the snapshot to GovCloud and to China, where every
// ARN has another partition: the output must be s's but for the partition.
func samePathsElsewhere(t *testing.T, db *sql.DB, s *Snapshot) {
	t.Helper()
	move := func(from, to string) {
		for table, cols := range Tables {
			for _, c := range cols {
				if table != "_snapshot_meta" { // a URL-encoded policy has encoded ARNs
					exec(t, db, `UPDATE `+table+` SET "`+c+`" = replace(replace("`+c+`", ?, ?), ?, ?)`, from, to, url.QueryEscape(from), url.QueryEscape(to))
				}
			}
		}
	}
	want := string(readAll(t, s))
	for _, partition := range []string{"arn:aws-us-gov:", "arn:aws-cn:"} {
		move("arn:aws:", partition)
		moved, err := Transform(context.Background(), db, Options{})
		move(partition, "arn:aws:")
		if err != nil {
			t.Errorf("%s: %v", partition, err)
			continue
		}
		if got := strings.ReplaceAll(string(readAll(t, moved)), partition, "arn:aws:"); got != want {
			for asset := range s.admins {
				there := strings.Replace(asset, "arn:aws:", partition, 1)
				if a, b := s.Fields(asset), moved.Fields(there); !slices.Equal(a, b) {
					t.Errorf("%s: open %q, want %q", there, b, a)
				}
			}
			t.Errorf("%s: the output differs", partition)
		}
	}
}

// Services in China have principals that end in .com or .com.cn, and a role may
// trust both.
func TestServicePrincipalInChina(t *testing.T) {
	for _, service := range []string{`"lambda.amazonaws.com"`, `"lambda.amazonaws.com.cn"`, `["lambda.amazonaws.com.cn","lambda.amazonaws.com"]`} {
		db := newDB(t)
		r := strong(t, db, serviceRole(t, db, "r", trusts(service)))
		strong(t, db, serviceRole(t, db, "other", trusts(`"ec2.amazonaws.com.cn"`)))
		u := user(t, db, "u", managed(t, db, "p", lambdaPassRole))
		s := run(t, db)
		if got := s.Evidence(u, "passrole_createfunction"); len(got) != 3 || !slices.Equal(got[0].Targets, []string{r}) {
			t.Errorf("%s: %+v, want three grants, iam:PassRole reaching only %s", service, got, r)
		}
	}
}

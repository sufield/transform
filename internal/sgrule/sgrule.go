// Package sgrule reads the inbound rules of security groups, for rds and vpc.
package sgrule

import _ "embed"

// SQL is the start of a query: table expressions for the inbound rules in the
// table vpc_security_group. See rules.sql.
//
//go:embed rules.sql
var SQL string

// Covers reports whether a rule counts for a TCP port, and if that is sure. Port 0
// is unknown: then only a rule for all ports is sure.
func Covers(protocol string, from, to, port int) (counts, sure bool) {
	switch {
	case protocol == "-1":
		return true, true
	case protocol != "tcp":
		return false, true
	case port == 0:
		return true, from == 0 && to == 65535
	}
	return from <= port && port <= to, true
}

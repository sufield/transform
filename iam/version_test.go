package iam

import (
	"regexp"
	"testing"
)

func TestVersion(t *testing.T) {
	if !regexp.MustCompile(`^[0-9]+\+[0-9a-f]{12}$`).MatchString(Version) {
		t.Errorf("Version %q is not <release>+<12 hex digits>", Version)
	}
}

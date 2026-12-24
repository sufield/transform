package transform

import (
	"os"
	osexec "os/exec"
	"strings"
	"testing"
)

// Every package of the library (root and each service, ./...) imports only
// the standard library and this module: no Stave, no cgo driver, nothing
// from the demo app. Its tests may use the pure-Go SQLite driver.
func TestImportsOnlyStdlib(t *testing.T) {
	out, err := osexec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, p := range strings.Fields(string(out)) {
		if p != "github.com/sufield/transform" && !strings.HasPrefix(p, "github.com/sufield/transform/") {
			t.Errorf("library depends on %s", p)
		}
	}
}

func TestGoModHasNoStaveOrCgo(t *testing.T) {
	b, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"github.com/sufield/stave", "github.com/mattn/go-sqlite3"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("go.mod lists %s", bad)
		}
	}
}

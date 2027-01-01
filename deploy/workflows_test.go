package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestWorkflowActionsArePinned: a tag can be moved to other code, a commit cannot. Dependabot
// updates the commit and the version in the comment.
func TestWorkflowActionsArePinned(t *testing.T) {
	files, _ := filepath.Glob("../.github/workflows/*.yml")
	uses, pinned := regexp.MustCompile(`uses:\s*(\S+)(.*)`), regexp.MustCompile(`^[\w./-]+@[0-9a-f]{40}$`)
	n := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range uses.FindAllStringSubmatch(string(b), -1) {
			n++
			if m[1][0] != '.' && (!pinned.MatchString(m[1]) || !regexp.MustCompile(`^ # v\d`).MatchString(m[2])) {
				t.Errorf("%s: pin %s to a commit and name its version in a comment", filepath.Base(f), m[1])
			}
		}
	}
	if n < 20 {
		t.Fatalf("only %d actions found", n)
	}
}

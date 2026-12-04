// Command eventcompat fails when event schemas changed incompatibly against a base git ref
// (CAP-KRN-008). Usage: go run ./tools/eventcompat [BASE_REF]
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing/fstest"

	"github.com/aetherion/aetherion/internal/events"
)

func main() {
	base := "origin/main"
	if len(os.Args) > 1 {
		base = os.Args[1]
	}
	cur, err := events.ParseSchemas(os.DirFS("api"), "events")
	if err != nil {
		fail("current schemas: %v", err)
	}
	ls, err := exec.Command("git", "ls-tree", "--name-only", base, "api/events/").Output()
	if err != nil {
		fmt.Printf("eventcompat: base %s not available (%v); checked %d current types for validity only\n", base, err, len(cur))
		return
	}
	old := fstest.MapFS{}
	for _, f := range strings.Fields(string(ls)) {
		b, err := exec.Command("git", "show", base+":"+f).Output()
		if err != nil {
			fail("read %s at %s: %v", f, base, err)
		}
		old["events/"+strings.TrimPrefix(f, "api/events/")] = &fstest.MapFile{Data: b}
	}
	if len(old) == 0 {
		fmt.Printf("eventcompat: no schemas at %s; %d current types are valid\n", base, len(cur))
		return
	}
	prev, err := events.ParseSchemas(old, "events")
	if err != nil {
		fail("base schemas: %v", err)
	}
	if p := events.Compatibility(prev, cur); len(p) > 0 {
		fail("breaking event schema changes against %s (add a new version file instead):\n  %s", base, strings.Join(p, "\n  "))
	}
	fmt.Printf("eventcompat: %d event types compatible with %s\n", len(cur), base)
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "eventcompat: "+f+"\n", a...)
	os.Exit(1)
}

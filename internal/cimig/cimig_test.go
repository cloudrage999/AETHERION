package cimig

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// TestTranslateDefaults runs the translated script through sh: Jenkins defaults with shell
// metacharacters arrive unchanged, and a variable set by the run wins over the default.
func TestTranslateDefaults(t *testing.T) {
	tricky := `it's "quoted" $HOME and \back` + "`tick`"
	d := &provider.PipelineDef{Name: "j", Params: []provider.PipelineParam{{Name: "MSG", Type: "string", Default: tricky}, {Name: "bad-name", Type: "string"}},
		Steps: []provider.PipelineStep{{Name: "s", Shell: `printf '%s' "$MSG"`}}, Unsupported: []string{}}
	rep, err := Translate(d, Input{Image: "alpine:3.20"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rep.NotMigrated, "|"), "bad-name") {
		t.Fatalf("not migrated: %v", rep.NotMigrated)
	}
	i := strings.Index(rep.Workflow, "set -e")
	j := strings.Index(rep.Workflow, "\nwhen:")
	if i < 0 {
		t.Fatal(rep.Workflow)
	}
	body := rep.Workflow[i:]
	if j > i {
		body = rep.Workflow[i:j]
	}
	var lines []string
	for _, l := range strings.Split(body, "\n") {
		lines = append(lines, strings.TrimSpace(l))
	}
	script := strings.ReplaceAll(strings.Join(lines, "\n"), "$$", "$") // what Woodpecker hands the shell
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil || string(out) != tricky {
		t.Fatalf("default: %q %v\n%s", out, err, script)
	}
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"MSG=from the run"}
	if out, _ := cmd.CombinedOutput(); string(out) != "from the run" {
		t.Fatalf("override: %q", out)
	}
}

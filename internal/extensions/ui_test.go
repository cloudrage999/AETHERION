package extensions

import (
	"os"
	"testing"
)

func TestExampleManifestUI(t *testing.T) {
	raw, err := os.ReadFile("../../examples/extensions/labeler/extension.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.UI == nil || len(m.UI.Pages) != 1 {
		t.Fatalf("ui: %+v", m.UI)
	}
	p := m.UI.Pages[0]
	if _, err := p.CheckForm(map[string]any{"team": "search", "note": "x"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []map[string]any{{}, {"team": "ops"}, {"team": "search", "x": 1}, {"team": 3}} {
		if _, err := p.CheckForm(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

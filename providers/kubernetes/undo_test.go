package kubernetes

import (
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestUndoManifest(t *testing.T) {
	live := func(name string) map[string]any {
		return comparable(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "data": map[string]any{"a": "1"},
			"metadata": map[string]any{"name": name, "namespace": "shop", "uid": "x", "resourceVersion": "9"}})
	}
	pl := &provider.Plan{Changes: []provider.PlannedChange{{Action: "update"}, {Action: "update"}}}
	doc := undoManifest(pl, []map[string]any{live("one"), live("two")})
	objs, _, _, err := parseManifest(doc, "", config{})
	if err != nil || len(objs) != 2 || objs[1].name != "two" || objs[1].ns != "shop" {
		t.Fatalf("the previous objects must be a manifest we accept: %v %v\n%s", objs, err, doc)
	}
	pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "create"})
	if d := undoManifest(pl, []map[string]any{live("one")}); d != "" {
		t.Fatalf("a plan that also creates objects is not undone by this: %s", d)
	}
}

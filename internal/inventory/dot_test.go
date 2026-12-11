package inventory

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDOTEscapesAndRenders(t *testing.T) {
	g := &Graph{Nodes: []GraphNode{
		{ID: "a", Type: "postgres.database", Name: `evil"]; x -> y; //`, Provider: "postgres", LifecycleState: "active"},
		{ID: "b", Type: "k8s.deployment", Name: "checkout\nline2", Provider: "kubernetes", Simulated: true},
	}, Edges: []GraphEdge{{Src: "b", Dst: "a", Type: "connects_to", Confidence: 0.6, Method: "inferred_name"}, {Src: "b", Dst: "a", Type: "uses", Confidence: 1, Method: "observed_runtime"}}, Truncated: true}
	dot := g.DOT(`acme "prod"`)
	s := string(dot)
	for _, want := range []string{`label="evil\"]; x -> y; //\npostgres.database"`, `"checkout\nline2\nk8s.deployment"`, `style="filled,dashed"`, `connects_to (60%, inferred_name)`, `"b" -> "a" [label="uses"]`, "cluster_0", "graph truncated", `label="acme \"prod\""`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "x -> y;\n") {
		t.Fatal("label escaped into structure")
	}
	svg, err := Render(context.Background(), dot, "svg")
	if errors.Is(err, ErrNoRenderer) {
		t.Skip("SKIPPED rendering: graphviz not installed")
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(svg, []byte("<svg")) || !bytes.Contains(svg, []byte("checkout")) || bytes.Contains(svg, []byte("<script")) {
		t.Fatalf("svg: %.300s", svg)
	}
	png, err := Render(context.Background(), dot, "png")
	if err != nil || !bytes.HasPrefix(png, []byte("\x89PNG")) {
		t.Fatalf("png: %v", err)
	}
	if _, err := Render(context.Background(), dot, "pdf"); err == nil {
		t.Fatal("pdf accepted")
	}
}

package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// DOT renders the graph in the Graphviz DOT language (CAP-INT-085). Entities are grouped into a
// cluster per provider; simulated entities are dashed and grey; inferred or declared edges are
// dashed and carry their confidence; observed edges are solid. Every label is escaped, so names
// from discovered systems cannot change the document's structure.
func (g *Graph) DOT(title string) []byte {
	var b bytes.Buffer
	b.WriteString("digraph aetherion {\n")
	fmt.Fprintf(&b, "  graph [label=%s, labelloc=t, fontname=\"Helvetica\", rankdir=LR, compound=true];\n", quote(title))
	b.WriteString("  node [fontname=\"Helvetica\", fontsize=10, style=filled, fillcolor=\"#f5f7fa\", color=\"#5b6b7f\"];\n")
	b.WriteString("  edge [fontname=\"Helvetica\", fontsize=8, color=\"#5b6b7f\"];\n")
	byProvider := map[string][]GraphNode{}
	for _, n := range g.Nodes {
		byProvider[n.Provider] = append(byProvider[n.Provider], n)
	}
	providers := make([]string, 0, len(byProvider))
	for p := range byProvider {
		providers = append(providers, p)
	}
	sort.Strings(providers)
	for i, p := range providers {
		fmt.Fprintf(&b, "  subgraph cluster_%d {\n    label=%s; style=rounded; color=\"#c3ccd6\";\n", i, quote(p))
		for _, n := range byProvider[p] {
			attrs := []string{"label=" + quote(n.Name+"\n"+n.Type), "shape=" + shape(n.Type)}
			if n.Simulated {
				attrs = append(attrs, `style="filled,dashed"`, `fillcolor="#eeeeee"`, `tooltip="SIMULATED"`)
			}
			if n.LifecycleState != "" && n.LifecycleState != "active" {
				attrs = append(attrs, `color="#b26a00"`)
			}
			fmt.Fprintf(&b, "    %s [%s];\n", quote(n.ID), strings.Join(attrs, ", "))
		}
		b.WriteString("  }\n")
	}
	for _, e := range g.Edges {
		attrs := []string{"label=" + quote(e.Type)}
		if !strings.HasPrefix(e.Method, "observed") {
			attrs = []string{"style=dashed", "label=" + quote(fmt.Sprintf("%s (%.0f%%, %s)", e.Type, e.Confidence*100, e.Method))}
		}
		fmt.Fprintf(&b, "  %s -> %s [%s];\n", quote(e.Src), quote(e.Dst), strings.Join(attrs, ", "))
	}
	if g.Truncated {
		b.WriteString("  truncated [label=\"graph truncated: raise limit or filter by type\", shape=note, fillcolor=\"#fff4d6\"];\n")
	}
	b.WriteString("}\n")
	return b.Bytes()
}

// quote returns a DOT double-quoted string with quotes, backslashes and newlines escaped.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r', 0:
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func shape(typ string) string {
	switch {
	case strings.Contains(typ, "database") || strings.Contains(typ, "schema") || strings.Contains(typ, "table") || strings.Contains(typ, "bucket"):
		return "cylinder"
	case strings.Contains(typ, "cluster") || strings.Contains(typ, "namespace") || strings.Contains(typ, "instance") || strings.Contains(typ, "server"):
		return "box3d"
	case strings.Contains(typ, "topic") || strings.Contains(typ, "queue") || strings.Contains(typ, "stream"):
		return "cds"
	case strings.Contains(typ, "user") || strings.Contains(typ, "role") || strings.Contains(typ, "login"):
		return "house"
	}
	return "box"
}

// ErrNoRenderer is returned when Graphviz is not installed.
var ErrNoRenderer = errors.New("graphviz (dot) is not installed on the control plane; download format=dot and render it yourself")

// Render turns DOT into SVG or PNG with the Graphviz dot binary (AETHER_DOT_BIN, default "dot"),
// with a deadline and an output cap.
func Render(ctx context.Context, dot []byte, format string) ([]byte, error) {
	if format != "svg" && format != "png" {
		return nil, fmt.Errorf("format must be svg or png")
	}
	bin := os.Getenv("AETHER_DOT_BIN")
	if bin == "" {
		bin = "dot"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return nil, ErrNoRenderer
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-T"+format)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.Stdin = bytes.NewReader(dot)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &limited{w: &out, n: 32 << 20}, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("graphviz failed: %v %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

type limited struct {
	w *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.w.Len()+len(p) > l.n {
		return 0, errors.New("rendered graph is too large")
	}
	return l.w.Write(p)
}

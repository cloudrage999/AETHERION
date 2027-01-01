// Command catalogctl validates the master capability catalog and generates docs.
//
//	catalogctl validate [-base old.yaml]   validate rules; with -base, forbid deletions
//	catalogctl generate                    write docs/CAPABILITY_CATALOG.md and docs/TRACEABILITY.md
//	catalogctl stats                       print counts
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aetherion/aetherion/internal/catalog"
	"github.com/aetherion/aetherion/internal/catalog/assess"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	file := fs.String("file", "catalog/capabilities.yaml", "catalog file")
	base := fs.String("base", "", "previous catalog file; deletions relative to it fail validation")
	root := fs.String("root", ".", "repository root (for evidence paths and outputs)")
	_ = fs.Parse(os.Args[2:])

	c, err := catalog.Load(filepath.Join(*root, *file))
	must(err)
	verified, err := assess.Catalog(c, assess.Reader{
		Files: func(dir string) ([]string, error) {
			es, err := os.ReadDir(filepath.Join(*root, dir))
			var out []string
			for _, e := range es {
				out = append(out, e.Name())
			}
			return out, err
		},
		Read: func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(*root, p)) },
	})
	must(err)
	c.SetVerification(verified)
	verifiedJSON, err := json.MarshalIndent(verified, "", " ")
	must(err)
	verifiedJSON = append(verifiedJSON, '\n')
	verifiedPath := filepath.Join(*root, "catalog/verification.json")
	switch os.Args[1] {
	case "validate":
		exists := func(ref string) bool {
			path, test, _ := strings.Cut(ref, "#")
			b, err := os.ReadFile(filepath.Join(*root, path))
			if err != nil {
				return false
			}
			return test == "" || strings.Contains(string(b), "func "+test+"(")
		}
		if err := c.Validate(exists); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if errs := c.Overclaims(verified); len(errs) > 0 {
			fmt.Fprintln(os.Stderr, errors.Join(errs...))
			os.Exit(1)
		}
		if cur, _ := os.ReadFile(verifiedPath); !bytes.Equal(cur, verifiedJSON) {
			fmt.Fprintln(os.Stderr, "catalog/verification.json is out of date; run go run ./cmd/catalogctl generate")
			os.Exit(1)
		}
		if *base != "" {
			old, err := catalog.Load(*base)
			must(err)
			if gone := c.Removed(old); len(gone) > 0 {
				fmt.Fprintf(os.Stderr, "capabilities removed (forbidden, use status: deprecated): %s\n", strings.Join(gone, ", "))
				os.Exit(1)
			}
		}
		st := c.Stats()
		fmt.Printf("catalog OK: %d capabilities, %d domains\n", st.Total, len(c.Domains))
	case "generate":
		must(os.WriteFile(verifiedPath, verifiedJSON, 0o644))
		must(os.WriteFile(filepath.Join(*root, "docs/CAPABILITY_CATALOG.md"), []byte(c.RenderMarkdown()), 0o644))
		must(os.WriteFile(filepath.Join(*root, "docs/TRACEABILITY.md"), []byte(c.RenderTraceability()), 0o644))
		fmt.Println("wrote catalog/verification.json, docs/CAPABILITY_CATALOG.md and docs/TRACEABILITY.md")
	case "stats":
		st := c.Stats()
		fmt.Printf("total=%d status=%v mode=%v tested=%v\n", st.Total, st.ByStatus, st.ByMode, st.ByVerification)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: catalogctl validate|generate|stats [-file f] [-base f] [-root dir]")
	os.Exit(2)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "catalogctl:", err)
		os.Exit(1)
	}
}

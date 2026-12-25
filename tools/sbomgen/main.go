// Command sbomgen writes a CycloneDX 1.6 JSON SBOM of what AETHERION ships (CAP-REL-009): the Go
// modules compiled into the binaries (from `go list -deps`, so test-only and tool modules are
// left out) and the web console's runtime npm packages (from package-lock.json, dev packages
// left out). It runs offline and is deterministic for a given tree, except for the timestamp,
// which comes from SOURCE_DATE_EPOCH when set.
//
//	go run ./tools/sbomgen -o aetherion.cdx.json [-version v1.2.3] [./cmd/...]
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

type license struct {
	License *struct {
		ID string `json:"id"`
	} `json:"license,omitempty"`
	Expression string `json:"expression,omitempty"`
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type component struct {
	Type     string    `json:"type"`
	BOMRef   string    `json:"bom-ref"`
	Group    string    `json:"group,omitempty"`
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	PURL     string    `json:"purl"`
	Scope    string    `json:"scope,omitempty"`
	Hashes   []hash    `json:"hashes,omitempty"`
	Licenses []license `json:"licenses,omitempty"`
}

type bom struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     any         `json:"metadata"`
	Components   []component `json:"components"`
}

func main() {
	out := flag.String("o", "-", "output file (- for stdout)")
	version := flag.String("version", "dev", "AETHERION version recorded as the SBOM subject")
	lock := flag.String("npm-lock", "web/package-lock.json", "npm lockfile of the web console (empty to skip)")
	flag.Parse()
	pkgs := flag.Args()
	if len(pkgs) == 0 {
		pkgs = []string{"./cmd/..."}
	}
	goComps, err := goModules(pkgs)
	if err != nil {
		fail(err)
	}
	comps := goComps
	if *lock != "" {
		npm, err := npmPackages(*lock)
		if err != nil {
			fail(err)
		}
		comps = append(comps, npm...)
	}
	b, err := Build(*version, comps, timestamp())
	if err != nil {
		fail(err)
	}
	if *out == "-" {
		os.Stdout.Write(b)
		return
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stderr, "sbomgen: %s: %d components\n", *out, len(comps))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "sbomgen:", err)
	os.Exit(1)
}

func timestamp() time.Time {
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(n, 0).UTC()
		}
	}
	return time.Now().UTC().Truncate(time.Second)
}

// Build assembles the SBOM document. Components are sorted by purl; the serial number is derived
// from the content so the same tree gives the same serial.
func Build(version string, comps []component, at time.Time) ([]byte, error) {
	sort.Slice(comps, func(i, j int) bool { return comps[i].PURL < comps[j].PURL })
	h := sha256.New()
	for _, c := range comps {
		io.WriteString(h, c.PURL+"\n")
	}
	io.WriteString(h, version)
	s := hex.EncodeToString(h.Sum(nil))
	serial := fmt.Sprintf("urn:uuid:%s-%s-5%s-a%s-%s", s[:8], s[8:12], s[13:16], s[17:20], s[20:32])
	doc := bom{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: serial, Version: 1, Components: comps,
		Metadata: map[string]any{
			"timestamp": at.Format(time.RFC3339),
			"tools":     map[string]any{"components": []any{map[string]any{"type": "application", "name": "aetherion-sbomgen", "version": version}}},
			"component": map[string]any{"type": "application", "bom-ref": "aetherion", "name": "aetherion", "version": version,
				"purl": "pkg:github/cloudrage999/aetherion@" + version, "licenses": []any{map[string]any{"license": map[string]any{"id": "Apache-2.0"}}}},
		}}
	return json.MarshalIndent(doc, "", "  ")
}

// goModules lists the modules whose packages the given main packages compile, with go.sum hashes.
func goModules(pkgs []string) ([]component, error) {
	cmd := exec.Command("go", append([]string{"list", "-deps", "-json=Module,Standard"}, pkgs...)...)
	cmd.Stderr = os.Stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	type mod struct {
		Path, Version string
		Main          bool
		Replace       *struct{ Path, Version string }
	}
	seen := map[string]component{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	for dec.More() {
		var p struct {
			Standard bool
			Module   *mod
		}
		if err := dec.Decode(&p); err != nil {
			return nil, err
		}
		if p.Standard || p.Module == nil || p.Module.Main {
			continue
		}
		m := *p.Module
		if m.Replace != nil && m.Replace.Version != "" {
			m.Path, m.Version = m.Replace.Path, m.Replace.Version
		}
		if _, ok := seen[m.Path]; ok {
			continue
		}
		c := component{Type: "library", Name: m.Path, Version: m.Version, PURL: GoPURL(m.Path, m.Version), Scope: "required"}
		c.BOMRef = c.PURL
		if sum := goSum(m.Path, m.Version); sum != "" {
			c.Hashes = []hash{{Alg: "SHA-256", Content: sum}}
		}
		seen[m.Path] = c
	}
	// The Go toolchain and standard library are compiled in too.
	gv, _ := exec.Command("go", "env", "GOVERSION").Output()
	if v := strings.TrimPrefix(strings.TrimSpace(string(gv)), "go"); v != "" {
		seen["stdlib"] = component{Type: "library", BOMRef: "pkg:golang/stdlib@v" + v, Name: "stdlib", Version: "v" + v, PURL: "pkg:golang/stdlib@v" + v, Scope: "required"}
	}
	out := make([]component, 0, len(seen))
	for _, c := range seen {
		out = append(out, c)
	}
	return out, nil
}

var sums map[string]string

// goSum returns the hex SHA-256 of a module's go.sum h1: hash (a hash of the module's file tree).
func goSum(path, version string) string {
	if sums == nil {
		sums = map[string]string{}
		b, _ := os.ReadFile("go.sum")
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 3 && strings.HasPrefix(f[2], "h1:") && !strings.HasSuffix(f[1], "/go.mod") {
				if raw, err := b64(f[2][3:]); err == nil {
					sums[f[0]+"@"+f[1]] = hex.EncodeToString(raw)
				}
			}
		}
	}
	return sums[path+"@"+version]
}

// GoPURL is the package URL of a Go module (purl spec: pkg:golang/namespace/name@version).
func GoPURL(path, version string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		parts[i] = purlEscape(p)
	}
	return "pkg:golang/" + strings.Join(parts, "/") + "@" + version
}

// npmPackages lists the runtime (non-dev) packages of an npm v2/v3 lockfile.
func npmPackages(lockPath string) ([]component, error) {
	b, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, err
	}
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Dev       bool   `json:"dev"`
			Optional  bool   `json:"optional"`
			License   any    `json:"license"`
			Integrity string `json:"integrity"`
			Link      bool   `json:"link"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("%s: %w", lockPath, err)
	}
	if lock.LockfileVersion < 2 {
		return nil, fmt.Errorf("%s: lockfile version %d has no packages map; use npm 7 or later", lockPath, lock.LockfileVersion)
	}
	seen := map[string]component{}
	for key, p := range lock.Packages {
		if key == "" || p.Dev || p.Link || p.Version == "" {
			continue
		}
		name := p.Name
		if name == "" {
			i := strings.LastIndex(key, "node_modules/")
			name = key[i+len("node_modules/"):]
		}
		group, short := "", name
		if strings.HasPrefix(name, "@") {
			if i := strings.Index(name, "/"); i > 0 {
				group, short = name[:i], name[i+1:]
			}
		}
		purl := "pkg:npm/" + short + "@" + p.Version
		if group != "" {
			purl = "pkg:npm/" + purlEscape(group) + "/" + short + "@" + p.Version
		}
		c := component{Type: "library", BOMRef: purl, Group: group, Name: short, Version: p.Version, PURL: purl, Scope: "required"}
		if p.Optional {
			c.Scope = "optional"
		}
		if lic, ok := p.License.(string); ok && lic != "" {
			if strings.ContainsAny(lic, " ()") {
				c.Licenses = []license{{Expression: lic}}
			} else {
				c.Licenses = []license{{License: &struct {
					ID string `json:"id"`
				}{ID: lic}}}
			}
		}
		if alg, val, ok := strings.Cut(p.Integrity, "-"); ok && alg == "sha512" {
			if raw, err := b64(val); err == nil {
				c.Hashes = []hash{{Alg: "SHA-512", Content: hex.EncodeToString(raw)}}
			}
		}
		seen[purl] = c
	}
	out := make([]component, 0, len(seen))
	for _, c := range seen {
		out = append(out, c)
	}
	return out, nil
}

func purlEscape(s string) string { return strings.ReplaceAll(s, "@", "%40") }

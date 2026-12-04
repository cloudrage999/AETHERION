package supplychain

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Component is one package found in an SBOM.
type Component struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	PURL      string   `json:"purl,omitempty"`
	Ecosystem string   `json:"ecosystem,omitempty"` // OSV ecosystem name derived from the purl
	Package   string   `json:"package,omitempty"`   // package name as OSV spells it
	Licenses  []string `json:"licenses"`            // SPDX ids or expressions as declared
}

// PURL is a parsed package URL.
type PURL struct {
	Type, Namespace, Name, Version string
}

// ParsePURL parses pkg:type/namespace/name@version?qualifiers#subpath.
func ParsePURL(s string) (*PURL, error) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return nil, fmt.Errorf("purl must start with pkg:")
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	var p PURL
	if i := strings.LastIndex(rest, "@"); i > 0 && i > strings.LastIndex(rest, "/") {
		v, err := url.PathUnescape(rest[i+1:])
		if err != nil {
			return nil, err
		}
		p.Version, rest = v, rest[:i]
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 {
		return nil, fmt.Errorf("purl needs a type and a name")
	}
	p.Type = strings.ToLower(parts[0])
	for i := range parts {
		u, err := url.PathUnescape(parts[i])
		if err != nil {
			return nil, err
		}
		parts[i] = u
	}
	p.Name = parts[len(parts)-1]
	p.Namespace = strings.Join(parts[1:len(parts)-1], "/")
	return &p, nil
}

var ecosystems = map[string]string{
	"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "gem": "RubyGems",
	"nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub", "swift": "SwiftURL", "deb": "Debian", "apk": "Alpine",
}

// OSVPackage maps a purl to the OSV ecosystem and package name; ok is false when unmapped.
func (p *PURL) OSVPackage() (ecosystem, name string, ok bool) {
	eco, ok := ecosystems[p.Type]
	if !ok {
		return "", "", false
	}
	switch p.Type {
	case "maven":
		if p.Namespace == "" {
			return eco, p.Name, true
		}
		return eco, p.Namespace + ":" + p.Name, true
	case "pypi":
		return eco, strings.ReplaceAll(strings.ToLower(p.Name), "_", "-"), true
	case "deb", "apk":
		return eco, p.Name, true
	}
	if p.Namespace != "" {
		return eco, p.Namespace + "/" + p.Name, true
	}
	return eco, p.Name, true
}

type cdxLicense struct {
	License *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	Group      string         `json:"group"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	Licenses   []cdxLicense   `json:"licenses"`
	Components []cdxComponent `json:"components"`
}

type spdxPackage struct {
	Name             string `json:"name"`
	VersionInfo      string `json:"versionInfo"`
	LicenseConcluded string `json:"licenseConcluded"`
	LicenseDeclared  string `json:"licenseDeclared"`
	ExternalRefs     []struct {
		ReferenceType    string `json:"referenceType"`
		ReferenceLocator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

// ParsedSBOM is the result of parsing an SBOM document.
type ParsedSBOM struct {
	Format      string      `json:"format"`
	SpecVersion string      `json:"spec_version"`
	Components  []Component `json:"components"`
}

// ParseSBOM parses a CycloneDX (JSON, 1.2+) or SPDX (JSON, 2.2+) document. Components are
// de-duplicated by purl (or name@version) and sorted.
func ParseSBOM(raw []byte) (*ParsedSBOM, error) {
	var head struct {
		BOMFormat   string          `json:"bomFormat"`
		SpecVersion string          `json:"specVersion"`
		SPDXVersion string          `json:"spdxVersion"`
		Components  []cdxComponent  `json:"components"`
		Packages    []spdxPackage   `json:"packages"`
		Metadata    json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("SBOM is not valid JSON: %w", err)
	}
	out := &ParsedSBOM{}
	seen := map[string]bool{}
	add := func(c Component) {
		c.Name, c.Version = strings.TrimSpace(c.Name), strings.TrimSpace(c.Version)
		if c.Name == "" {
			return
		}
		if c.PURL != "" {
			if p, err := ParsePURL(c.PURL); err == nil {
				if eco, name, ok := p.OSVPackage(); ok {
					c.Ecosystem, c.Package = eco, name
				}
				if c.Version == "" {
					c.Version = p.Version
				}
			}
		}
		key := c.PURL
		if key == "" {
			key = c.Name + "@" + c.Version
		}
		if seen[key] {
			return
		}
		seen[key] = true
		if c.Licenses == nil {
			c.Licenses = []string{}
		}
		out.Components = append(out.Components, c)
	}
	switch {
	case strings.EqualFold(head.BOMFormat, "CycloneDX"):
		out.Format, out.SpecVersion = "cyclonedx", head.SpecVersion
		var walk func([]cdxComponent)
		walk = func(cs []cdxComponent) {
			for _, c := range cs {
				if c.Type == "file" { // Syft lists scanned files; they are not packages
					walk(c.Components)
					continue
				}
				name := c.Name
				if c.Group != "" {
					name = c.Group + "/" + c.Name
				}
				comp := Component{Name: name, Version: c.Version, PURL: c.PURL}
				for _, l := range c.Licenses {
					switch {
					case l.Expression != "":
						comp.Licenses = append(comp.Licenses, l.Expression)
					case l.License != nil && l.License.ID != "":
						comp.Licenses = append(comp.Licenses, l.License.ID)
					case l.License != nil && l.License.Name != "":
						comp.Licenses = append(comp.Licenses, l.License.Name)
					}
				}
				add(comp)
				walk(c.Components)
			}
		}
		walk(head.Components)
	case strings.HasPrefix(head.SPDXVersion, "SPDX-"):
		out.Format, out.SpecVersion = "spdx", strings.TrimPrefix(head.SPDXVersion, "SPDX-")
		for _, p := range head.Packages {
			comp := Component{Name: p.Name, Version: p.VersionInfo}
			for _, r := range p.ExternalRefs {
				if r.ReferenceType == "purl" {
					comp.PURL = r.ReferenceLocator
				}
			}
			lic := p.LicenseConcluded
			if lic == "" || lic == "NOASSERTION" || lic == "NONE" {
				lic = p.LicenseDeclared
			}
			if lic != "" && lic != "NOASSERTION" && lic != "NONE" {
				comp.Licenses = []string{lic}
			}
			add(comp)
		}
	default:
		return nil, fmt.Errorf("unsupported SBOM: expected CycloneDX JSON (bomFormat) or SPDX JSON (spdxVersion)")
	}
	sort.Slice(out.Components, func(i, j int) bool {
		if out.Components[i].Name != out.Components[j].Name {
			return out.Components[i].Name < out.Components[j].Name
		}
		return out.Components[i].Version < out.Components[j].Version
	})
	if out.Components == nil {
		out.Components = []Component{}
	}
	return out, nil
}

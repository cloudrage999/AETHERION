package supplychain

import "testing"

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0}, {"v1.2.3", "1.2.3", 0}, {"1.2.3", "1.2.10", -1}, {"1.10.0", "1.9.9", 1},
		{"1.0.0-rc1", "1.0.0", -1}, {"1.0.0", "1.0.0-beta", 1}, {"1.0", "1.0.0", 0}, {"2.0.0+build", "2.0.0", 0},
		{"1.0.0-alpha", "1.0.0-beta", -1}, {"4.17.20", "4.17.21", -1},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestAffected(t *testing.T) {
	r := []Range{{Type: "SEMVER", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "4.17.21"}}}}
	if !Affected("4.17.20", r, nil) || Affected("4.17.21", r, nil) || Affected("5.0.0", r, nil) {
		t.Fatal("simple range")
	}
	multi := []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "2.0.0"}, {Fixed: "2.3.1"}, {Introduced: "3.0.0"}, {LastAffected: "3.1.0"}}}}
	for v, want := range map[string]bool{"1.9.0": false, "2.0.0": true, "2.3.0": true, "2.3.1": false, "2.9": false, "3.0.0": true, "3.1.0": true, "3.1.1": false} {
		if Affected(v, multi, nil) != want {
			t.Errorf("Affected(%s) want %v", v, want)
		}
	}
	if !Affected("1.0.1", nil, []string{"1.0.1"}) || Affected("", r, nil) {
		t.Fatal("explicit versions")
	}
	if FixedVersion("2.1.0", multi) != "2.3.1" {
		t.Fatal("fixed version")
	}
}

func TestPURL(t *testing.T) {
	p, err := ParsePURL("pkg:npm/%40babel/core@7.0.0?x=1")
	if err != nil || p.Namespace != "@babel" || p.Name != "core" || p.Version != "7.0.0" {
		t.Fatalf("%+v %v", p, err)
	}
	eco, name, _ := p.OSVPackage()
	if eco != "npm" || name != "@babel/core" {
		t.Fatal(eco, name)
	}
	m, _ := ParsePURL("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
	if eco, name, _ := m.OSVPackage(); eco != "Maven" || name != "org.apache.logging.log4j:log4j-core" {
		t.Fatal(eco, name)
	}
	g, _ := ParsePURL("pkg:golang/golang.org/x/net@v0.17.0")
	if eco, name, _ := g.OSVPackage(); eco != "Go" || name != "golang.org/x/net" || g.Version != "v0.17.0" {
		t.Fatal(eco, name)
	}
}

func TestParseSBOM(t *testing.T) {
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	 {"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"license":{"id":"MIT"}}],
	  "components":[{"name":"inner","version":"1.0.0","licenses":[{"expression":"MIT OR GPL-3.0-only"}]}]},
	 {"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}`
	s, err := ParseSBOM([]byte(cdx))
	if err != nil || s.Format != "cyclonedx" || len(s.Components) != 2 || s.Components[1].Ecosystem != "npm" || s.Components[0].Licenses[0] != "MIT OR GPL-3.0-only" {
		t.Fatalf("%+v %v", s, err)
	}
	spdx := `{"spdxVersion":"SPDX-2.3","packages":[{"name":"requests","versionInfo":"2.31.0","licenseConcluded":"NOASSERTION","licenseDeclared":"Apache-2.0",
	 "externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/requests@2.31.0"}]}]}`
	s, err = ParseSBOM([]byte(spdx))
	if err != nil || s.Format != "spdx" || s.SpecVersion != "2.3" || s.Components[0].Package != "requests" || s.Components[0].Licenses[0] != "Apache-2.0" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := ParseSBOM([]byte(`{"foo":1}`)); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestEvaluateLicense(t *testing.T) {
	deny := []string{"GPL-3.0-only", "AGPL-3.0-only"}
	for expr, want := range map[string]LicenseVerdict{
		"MIT": LicenseAllowed, "GPL-3.0-only": LicenseDenied, "MIT OR GPL-3.0-only": LicenseAllowed,
		"MIT AND GPL-3.0-only": LicenseDenied, "(MIT AND Apache-2.0) OR AGPL-3.0-only": LicenseAllowed,
		"": LicenseUnknown, "NOASSERTION": LicenseUnknown, "GPL-2.0-only WITH Classpath-exception-2.0": LicenseAllowed,
	} {
		if got := EvaluateLicense(expr, nil, deny); got != want {
			t.Errorf("%q: %s want %s", expr, got, want)
		}
	}
	if EvaluateLicense("BSD-3-Clause", []string{"MIT", "Apache-2.0"}, nil) != LicenseDenied || EvaluateLicense("mit", []string{"MIT"}, nil) != LicenseAllowed {
		t.Fatal("allow list")
	}
}

func TestCVSS3(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N": 5.4,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		got, ok := CVSS3Score(v)
		if !ok || got != want {
			t.Errorf("%s = %v (%v), want %v", v, got, ok, want)
		}
	}
	if _, ok := CVSS3Score("CVSS:2.0/AV:N"); ok {
		t.Fatal("v2 accepted")
	}
	if SeverityFromScore(9.8) != "critical" || SeverityFromScore(5.4) != "medium" {
		t.Fatal("severity")
	}
}

// TestParseSyftSBOM uses the shape `syft <image> -o cyclonedx-json` and `-o spdx-json` emit:
// tool metadata, bom-refs, CPEs, properties, file components and an operating-system
// component, none of which may break parsing.
func TestParseSyftSBOM(t *testing.T) {
	cdx := `{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","bomFormat":"CycloneDX","specVersion":"1.6",
	 "serialNumber":"urn:uuid:5d2b","version":1,
	 "metadata":{"timestamp":"2026-11-30T10:00:00Z","tools":{"components":[{"type":"application","author":"anchore","name":"syft","version":"1.18.1"}]},
	  "component":{"bom-ref":"af63","type":"container","name":"registry.example/shop-api","version":"sha256:abc"}},
	 "components":[
	  {"bom-ref":"pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&distro=debian-12&package-id=1a","type":"library","publisher":"Debian OpenSSL Team","name":"libssl3","version":"3.0.15-1~deb12u1",
	   "licenses":[{"license":{"name":"Apache-2.0"}}],"cpe":"cpe:2.3:a:libssl3:libssl3:3.0.15-1~deb12u1:*:*:*:*:*:*:*","purl":"pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&distro=debian-12",
	   "properties":[{"name":"syft:package:foundBy","value":"dpkg-db-cataloger"},{"name":"syft:package:type","value":"deb"}]},
	  {"bom-ref":"pkg:golang/github.com/jackc/pgx/v5@v5.7.1?package-id=2b","type":"library","name":"github.com/jackc/pgx/v5","version":"v5.7.1",
	   "purl":"pkg:golang/github.com/jackc/pgx/v5@v5.7.1","properties":[{"name":"syft:package:language","value":"go"}]},
	  {"bom-ref":"os:debian@12","type":"operating-system","name":"debian","version":"12","description":"Debian GNU/Linux 12 (bookworm)","swid":{"tagId":"debian","name":"debian","version":"12"}},
	  {"bom-ref":"f1","type":"file","name":"/usr/lib/x86_64-linux-gnu/libssl.so.3","hashes":[{"alg":"SHA-256","content":"00"}]}],
	 "dependencies":[{"ref":"af63","dependsOn":["os:debian@12"]}]}`
	s, err := ParseSBOM([]byte(cdx))
	if err != nil || s.Format != "cyclonedx" || s.SpecVersion != "1.6" {
		t.Fatalf("%+v %v", s, err)
	}
	eco := map[string]string{}
	for _, c := range s.Components {
		eco[c.Package] = c.Ecosystem
	}
	if len(s.Components) != 3 || eco["libssl3"] != "Debian" || eco["github.com/jackc/pgx/v5"] != "Go" {
		t.Fatalf("syft components: %+v", s.Components)
	}
	spdx := `{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"registry.example/shop-api",
	 "creationInfo":{"creators":["Organization: Anchore, Inc","Tool: syft-1.18.1"],"created":"2026-11-30T10:00:00Z"},
	 "packages":[{"name":"libssl3","SPDXID":"SPDXRef-Package-deb-libssl3-1a","versionInfo":"3.0.15-1~deb12u1","supplier":"Person: Debian OpenSSL Team","downloadLocation":"NOASSERTION","filesAnalyzed":false,
	   "licenseConcluded":"NOASSERTION","licenseDeclared":"Apache-2.0","copyrightText":"NOASSERTION",
	   "externalRefs":[{"referenceCategory":"SECURITY","referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:libssl3:libssl3:3.0.15:*:*:*:*:*:*:*"},
	     {"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&distro=debian-12"}]},
	  {"name":"registry.example/shop-api","SPDXID":"SPDXRef-DocumentRoot-Image","versionInfo":"sha256:abc","downloadLocation":"NOASSERTION","primaryPackagePurpose":"CONTAINER"}],
	 "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-DocumentRoot-Image","relationshipType":"DESCRIBES"}]}`
	s, err = ParseSBOM([]byte(spdx))
	if err != nil || s.Format != "spdx" {
		t.Fatalf("%+v %v", s, err)
	}
	found := false
	for _, c := range s.Components {
		if c.Package == "libssl3" && c.Ecosystem == "Debian" && len(c.Licenses) == 1 && c.Licenses[0] == "Apache-2.0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("syft spdx components: %+v", s.Components)
	}
}

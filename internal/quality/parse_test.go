package quality

import (
	"fmt"
	"testing"
)

func sarif(tool, version, rules, results string) []byte {
	return []byte(fmt.Sprintf(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":%q,"version":%q,"rules":[%s]}},"results":[%s]}]}`, tool, version, rules, results))
}

func loc(uri string, line int) string {
	return fmt.Sprintf(`"locations":[{"physicalLocation":{"artifactLocation":{"uri":%q},"region":{"startLine":%d,"startColumn":5}}}]`, uri, line)
}

func TestSARIFTools(t *testing.T) {
	cases := []struct {
		name, category, severity, rule string
		raw                            []byte
	}{
		{"semgrep", "sast", "high", "python.lang.security.audit.eval-detected",
			sarif("Semgrep OSS", "1.90.0", `{"id":"python.lang.security.audit.eval-detected","defaultConfiguration":{"level":"error"},"properties":{"tags":["CWE-95"]}}`,
				`{"ruleId":"python.lang.security.audit.eval-detected","message":{"text":"Detected eval"},`+loc("app/views.py", 42)+`}`)},
		{"gitleaks", "secrets", "high", "aws-access-token",
			sarif("gitleaks", "8.18.0", `{"id":"aws-access-token","shortDescription":{"text":"AWS"}}`,
				`{"ruleId":"aws-access-token","message":{"text":"aws-access-token has detected secret for file config/prod.env."},`+loc("config/prod.env", 3)+`,"partialFingerprints":{"commitSha":"abc","author":"dev"}}`)},
		{"trivy", "container", "critical", "CVE-2021-44228",
			sarif("Trivy", "0.50.0", `{"id":"CVE-2021-44228","properties":{"security-severity":"10.0","tags":["vulnerability","security","CRITICAL"]}}`,
				`{"ruleId":"CVE-2021-44228","ruleIndex":0,"level":"error","message":{"text":"Package: log4j-core 2.14.1"},`+loc("app.jar", 1)+`}`)},
		{"grype", "container", "high", "CVE-2022-0778-openssl",
			sarif("Grype", "0.74.0", `{"id":"CVE-2022-0778-openssl","properties":{"security-severity":"7.5"}}`,
				`{"ruleId":"CVE-2022-0778-openssl","message":{"text":"openssl 1.1.1l"},`+loc("/lib/libssl.so.1.1", 1)+`}`)},
		{"osv-scanner", "sca", "medium", "GHSA-xxxx",
			sarif("osv-scanner", "1.7.0", `{"id":"GHSA-xxxx"}`, `{"ruleId":"GHSA-xxxx","level":"warning","message":{"text":"Package lodash@4.17.20 is vulnerable"},`+loc("package-lock.json", 1)+`}`)},
		{"cppcheck", "sast", "high", "nullPointer",
			sarif("Cppcheck", "2.13", `{"id":"nullPointer","defaultConfiguration":{"level":"error"}}`, `{"ruleId":"nullPointer","message":{"text":"Null pointer dereference: p"},`+loc("src/parser.c", 88)+`}`)},
		{"checkov", "iac", "high", "CKV_AWS_20",
			sarif("checkov", "3.2.0", `{"id":"CKV_AWS_20","defaultConfiguration":{"level":"error"}}`, `{"ruleId":"CKV_AWS_20","message":{"text":"S3 bucket allows public READ"},`+loc("infra/s3.tf", 4)+`}`)},
		{"clang static analyzer", "sast", "medium", "core.DivideZero",
			sarif("clang static analyzer", "17.0.6", `{"id":"core.DivideZero"}`, `{"ruleId":"core.DivideZero","message":{"text":"Division by zero"},`+loc("file:///src/math.c", 12)+`}`)},
	}
	for _, c := range cases {
		p, err := ParseSARIF(c.raw, "")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		f := p.Findings[0]
		if p.Tool != c.name && !(c.name == "semgrep" && p.Tool == "semgrep oss") || f.Category != c.category || f.Severity != c.severity || f.RuleID != c.rule || f.Line == 0 || f.File == "" {
			t.Errorf("%s: %+v tool=%s", c.name, f, p.Tool)
		}
	}
	// Fingerprints ignore line moves.
	a, _ := ParseSARIF(sarif("Cppcheck", "2", `{"id":"x"}`, `{"ruleId":"x","message":{"text":"m"},`+loc("a.c", 1)+`}`), "")
	b, _ := ParseSARIF(sarif("Cppcheck", "2", `{"id":"x"}`, `{"ruleId":"x","message":{"text":"m"},`+loc("a.c", 50)+`}`), "")
	if a.Findings[0].Fingerprint != b.Findings[0].Fingerprint {
		t.Fatal("fingerprint must not depend on the line")
	}
	if _, err := ParseSARIF([]byte(`{"version":"1.0"}`), ""); err == nil {
		t.Fatal("non-2.1 SARIF accepted")
	}
}

func TestNativeFormats(t *testing.T) {
	ct := []byte("12 warnings generated.\n/src/a.cpp:10:3: warning: use nullptr [modernize-use-nullptr]\n    p = NULL;\n/src/b.cpp:7:1: error: called C++ object pointer is null [clang-analyzer-core.CallAndMessage]\n")
	p, err := ParseClangTidy(ct, "")
	if err != nil || len(p.Findings) != 2 || p.Findings[1].Severity != "high" || p.Findings[0].RuleID != "modernize-use-nullptr" || p.Findings[0].Line != 10 {
		t.Fatalf("clang-tidy: %+v %v", p, err)
	}
	asan := []byte(`=================================================================
==4242==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010 at pc 0x0000004c4e5d bp 0x7ffc sp 0x7ffc
READ of size 4 at 0x602000000010 thread T0
    #0 0x4c4e5c in Cache::get(int) /src/cache.cc:41:12
    #1 0x4c5a00 in main /src/main.cc:9:3
WARNING: ThreadSanitizer: data race (pid=777)
  Write of size 4 at 0x7b04 by thread T1:
    #0 0x4a1 in worker /src/pool.cc:22 (app+0x4a1)
/src/math.cc:5:12: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
`)
	p, err = ParseSanitizer(asan, "")
	if err != nil || len(p.Findings) != 3 || p.Findings[0].File != "/src/cache.cc" || p.Findings[0].Line != 41 || p.Findings[0].Category != "runtime" || p.Findings[2].RuleID != "ubsan/runtime-error" {
		t.Fatalf("sanitizer: %+v %v", p.Findings, err)
	}
	vg := []byte(`<?xml version="1.0"?><valgrindoutput><protocolversion>4</protocolversion><tool>memcheck</tool>
<error><unique>0x0</unique><kind>InvalidRead</kind><what>Invalid read of size 4</what><stack><frame><ip>0x1</ip><fn>main</fn><dir>/src</dir><file>main.c</file><line>14</line></frame></stack></error>
<error><unique>0x1</unique><kind>Leak_DefinitelyLost</kind><xwhat><text>40 bytes in 1 blocks are definitely lost</text></xwhat><stack><frame><fn>malloc</fn></frame><frame><fn>make</fn><file>list.c</file><line>3</line></frame></stack></error>
</valgrindoutput>`)
	p, err = ParseValgrind(vg, "")
	if err != nil || len(p.Findings) != 2 || p.Findings[0].Line != 14 || p.Findings[1].Severity != "medium" || p.Findings[1].File != "list.c" {
		t.Fatalf("valgrind: %+v %v", p.Findings, err)
	}
	sq := []byte(`{"total":2,"issues":[{"key":"AY1","rule":"go:S1192","severity":"MINOR","component":"shop:internal/a.go","line":3,"message":"Define a constant","type":"CODE_SMELL","status":"OPEN"},{"key":"AY2","rule":"go:S2068","severity":"BLOCKER","component":"shop:cfg.go","line":9,"message":"Hard-coded password","type":"VULNERABILITY","status":"OPEN"},{"key":"AY3","rule":"x","severity":"MAJOR","component":"shop:z.go","message":"old","type":"BUG","status":"CLOSED"}]}`)
	p, err = ParseSonarQube(sq, "")
	if err != nil || len(p.Findings) != 2 || p.Findings[1].Severity != "critical" || p.Findings[0].File != "internal/a.go" {
		t.Fatalf("sonarqube: %+v %v", p.Findings, err)
	}
	for tool, out := range map[string]string{
		"gofmt":    "internal/a.go\ncmd/b.go\n",
		"prettier": "Checking formatting...\n[warn] src/App.tsx\n[warn] src/main.ts\n[warn] Code style issues found in 2 files. Run Prettier to fix.\n",
		"black":    "would reformat app/models.py\nwould reformat app/views.py\nOh no! 💥 💔 💥\n2 files would be reformatted.\n",
	} {
		p, err := ParseFormatList([]byte(out), tool)
		if err != nil || len(p.Findings) != 2 || p.Findings[0].Category != "format" {
			t.Errorf("%s: %+v %v", tool, p, err)
		}
	}
}

func TestCoverage(t *testing.T) {
	c, err := ParseCoverage([]byte(`<?xml version="1.0" ?><coverage version="7.4" timestamp="1" lines-valid="200" lines-covered="150" line-rate="0.75"></coverage>`))
	if err != nil || c.Percent != 75 || c.Format != "cobertura" {
		t.Fatalf("cobertura: %+v %v", c, err)
	}
	c, err = ParseCoverage([]byte("TN:\nSF:src/a.ts\nDA:1,1\nLF:10\nLH:8\nend_of_record\nSF:src/b.ts\nLF:10\nLH:2\nend_of_record\n"))
	if err != nil || c.Percent != 50 || c.Format != "lcov" {
		t.Fatalf("lcov: %+v %v", c, err)
	}
	c, err = ParseCoverage([]byte("mode: set\nx/a.go:3.10,5.2 2 1\nx/a.go:7.1,9.2 3 0\nx/a.go:3.10,5.2 2 0\n"))
	if err != nil || c.Covered != 2 || c.Total != 5 || c.Percent != 40 {
		t.Fatalf("go: %+v %v", c, err)
	}
	if _, err := ParseCoverage([]byte("hello")); err == nil {
		t.Fatal("garbage accepted")
	}
}

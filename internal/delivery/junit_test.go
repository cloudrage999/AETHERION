package delivery

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// Fixtures follow each tool's own JUnit XML shape.
var fixtures = map[string]string{
	"googletest": `<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="3" failures="1" disabled="1" errors="0" time="0.012" timestamp="2026-12-01T10:00:00" name="AllTests">
  <testsuite name="MathTest" tests="3" failures="1" disabled="1" skipped="0" errors="0" time="0.012">
    <testcase name="Adds" status="run" result="completed" time="0.001" classname="MathTest"/>
    <testcase name="Divides" status="run" result="completed" time="0.010" classname="MathTest">
      <failure message="math_test.cc:12&#x0A;Expected equality of these values:&#x0A;  2&#x0A;  3" type=""><![CDATA[math_test.cc:12]]></failure>
    </testcase>
    <testcase name="DISABLED_Slow" status="notrun" result="suppressed" time="0" classname="MathTest"/>
  </testsuite>
</testsuites>`,
	"catch2": `<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="tests" errors="0" failures="0" tests="2" hostname="tbd" time="0.003" timestamp="2026-12-01T10:00:00Z">
    <testcase classname="tests.global" name="vectors can be sized and resized" time="0.001" status="run"/>
    <testcase classname="tests.global" name="factorials are computed" time="0.002" status="run"/>
  </testsuite>
</testsuites>`,
	"pytest": `<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" errors="1" failures="0" skipped="1" tests="3" time="0.21" timestamp="2026-12-01T10:00:00" hostname="ci"><testcase classname="tests.test_api" name="test_ok" time="0.01" /><testcase classname="tests.test_api" name="test_db" time="0.10"><error message="failed on setup with &quot;ConnectionRefusedError&quot;">conftest.py:9</error></testcase><testcase classname="tests.test_api" name="test_later" time="0.00"><skipped type="pytest.skip" message="not ready">skip</skipped></testcase></testsuite></testsuites>`,
	"junit": `<?xml version="1.0" encoding="UTF-8"?>
<testsuite xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" name="com.example.OrderServiceTest" time="0.5" tests="2" errors="0" skipped="0" failures="1">
  <properties><property name="java.version" value="21"/></properties>
  <testcase name="createsOrder" classname="com.example.OrderServiceTest" time="0.2"/>
  <testcase name="rejectsEmptyCart" classname="com.example.OrderServiceTest" time="0.3">
    <failure message="expected: &lt;400&gt; but was: &lt;200&gt;" type="org.opentest4j.AssertionFailedError">org.opentest4j.AssertionFailedError</failure>
  </testcase>
</testsuite>`,
	"playwright": `<testsuites id="" name="" tests="2" failures="0" skipped="0" errors="0" time="4.2">
<testsuite name="checkout.spec.ts" timestamp="2026-12-01T10:00:00.000Z" hostname="chromium" tests="2" failures="0" skipped="0" time="4.2" errors="0">
<testcase name="checkout › pays with card" classname="checkout.spec.ts" time="2.1"></testcase>
<testcase name="checkout › shows totals" classname="checkout.spec.ts" time="2.1"></testcase>
</testsuite>
</testsuites>`,
}

func TestParseJUnitTools(t *testing.T) {
	want := map[string][5]int{ // tests, failures, errors, skipped, failed cases
		"googletest": {3, 1, 0, 1, 1}, "catch2": {2, 0, 0, 0, 0}, "pytest": {3, 0, 1, 1, 1}, "junit": {2, 1, 0, 0, 1}, "playwright": {2, 0, 0, 0, 0},
	}
	for tool, x := range fixtures {
		r, err := ParseJUnit([]byte(x), "")
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		if r.Tool != tool {
			t.Errorf("%s detected as %s", tool, r.Tool)
		}
		got := [5]int{r.Tests, r.Failures, r.Errors, r.Skipped, len(r.FailedCases)}
		if got != want[tool] {
			t.Errorf("%s: got %v want %v", tool, got, want[tool])
		}
	}
	r, _ := ParseJUnit([]byte(fixtures["googletest"]), "googletest")
	if r.FailedCases[0].Message != "math_test.cc:12" || r.FailedCases[0].Suite != "MathTest" {
		t.Fatalf("failure detail: %+v", r.FailedCases[0])
	}
	if _, err := ParseJUnit([]byte(`<html></html>`), ""); err == nil {
		t.Fatal("non-JUnit accepted")
	}
	if _, err := ParseJUnit([]byte(fixtures["catch2"]), "nunit"); err == nil {
		t.Fatal("unknown tool accepted")
	}
}

func TestWebhooks(t *testing.T) {
	body := []byte(`{"action":"completed","workflow_run":{"id":42,"run_number":7,"head_sha":"abc123","head_branch":"main","status":"completed","conclusion":"failure","html_url":"https://github.com/o/r/actions/runs/42","run_started_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-01T10:05:00Z","triggering_actor":{"login":"dev"}}}`)
	m := hmac.New(sha256.New, []byte("s3cret"))
	m.Write(body)
	sig := "sha256=" + hex.EncodeToString(m.Sum(nil))
	if !VerifyGitHubSignature("s3cret", body, sig) || VerifyGitHubSignature("other", body, sig) || VerifyGitHubSignature("s3cret", body, "sha1=x") {
		t.Fatal("github signature")
	}
	in, err := FromGitHubWorkflowRun(body)
	if err != nil || in.Status != "failed" || in.ExternalID != "42" || in.CommitSHA != "abc123" || in.FinishedAt == nil {
		t.Fatalf("%+v %v", in, err)
	}
	gl := []byte(`{"object_kind":"pipeline","object_attributes":{"id":99,"iid":3,"sha":"def456","ref":"main","status":"success","created_at":"2026-12-01 10:00:00 UTC","finished_at":"2026-12-01 10:04:00 UTC","url":"https://gitlab.example/p/-/pipelines/99"},"user":{"username":"dev"},"builds":[{"name":"unit","stage":"test","status":"success"}]}`)
	g, err := FromGitLabPipeline(gl)
	if err != nil || g.Status != "succeeded" || len(g.Stages) != 1 || g.Stages[0].Name != "test/unit" || g.StartedAt == nil {
		t.Fatalf("%+v %v", g, err)
	}
	if !VerifyGitLabToken("tok", "tok") || VerifyGitLabToken("tok", "nope") || VerifyGitLabToken("", "") {
		t.Fatal("gitlab token")
	}
}

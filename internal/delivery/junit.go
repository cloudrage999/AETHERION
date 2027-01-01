package delivery

import (
	"github.com/aetherion/aetherion/pkg/clip"

	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

// TestReport is a parsed JUnit XML report. GoogleTest (--gtest_output=xml), Catch2
// (--reporter junit), pytest (--junitxml), Maven Surefire/Gradle (JUnit) and Playwright
// (reporter "junit") all write this format; Tool records which one produced it.
type TestReport struct {
	Tool        string     `json:"tool"`
	Tests       int        `json:"tests"`
	Failures    int        `json:"failures"`
	Errors      int        `json:"errors"`
	Skipped     int        `json:"skipped"`
	DurationS   float64    `json:"duration_s"`
	FailedCases []TestCase `json:"failed_cases"`
}

// TestCase is one failing or erroring case.
type TestCase struct {
	Suite   string `json:"suite"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // failure | error
	Message string `json:"message"`
}

type xCase struct {
	Name      string  `xml:"name,attr"`
	Classname string  `xml:"classname,attr"`
	Time      string  `xml:"time,attr"`
	Status    string  `xml:"status,attr"` // GoogleTest: run | notrun
	Result    string  `xml:"result,attr"` // GoogleTest: completed | skipped | suppressed
	Failure   []xFail `xml:"failure"`
	Error     []xFail `xml:"error"`
	Skipped   *struct {
		Message string `xml:"message,attr"`
	} `xml:"skipped"`
}

type xFail struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

type xSuite struct {
	Name   string   `xml:"name,attr"`
	Cases  []xCase  `xml:"testcase"`
	Suites []xSuite `xml:"testsuite"`
}

// KnownTools are the producers AETHERION recognises by name.
var KnownTools = []string{"googletest", "catch2", "pytest", "junit", "playwright", "generic"}

// ParseJUnit parses a JUnit XML report (<testsuites> or a single <testsuite>). Counts come from
// the test cases themselves, not from summary attributes, so an inconsistent header cannot
// hide a failure.
func ParseJUnit(raw []byte, tool string) (*TestReport, error) {
	tool = strings.ToLower(strings.TrimSpace(tool))
	if tool == "" {
		tool = detectTool(raw)
	}
	ok := false
	for _, t := range KnownTools {
		ok = ok || t == tool
	}
	if !ok {
		return nil, fmt.Errorf("tool must be one of %s", strings.Join(KnownTools, ", "))
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	var root struct {
		XMLName xml.Name
		xSuite
	}
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("not a JUnit XML report: %v", err)
	}
	if root.XMLName.Local != "testsuites" && root.XMLName.Local != "testsuite" {
		return nil, fmt.Errorf("not a JUnit XML report: root element is <%s>", root.XMLName.Local)
	}
	r := &TestReport{Tool: tool, FailedCases: []TestCase{}}
	var walk func(s xSuite, parent string)
	walk = func(s xSuite, parent string) {
		name := s.Name
		if name == "" {
			name = parent
		}
		for _, c := range s.Cases {
			r.Tests++
			var d float64
			fmt.Sscanf(c.Time, "%g", &d)
			r.DurationS += d
			suite := c.Classname
			if suite == "" {
				suite = name
			}
			switch {
			case len(c.Error) > 0:
				r.Errors++
				r.FailedCases = append(r.FailedCases, TestCase{Suite: suite, Name: c.Name, Kind: "error", Message: msg(c.Error[0])})
			case len(c.Failure) > 0:
				r.Failures++
				r.FailedCases = append(r.FailedCases, TestCase{Suite: suite, Name: c.Name, Kind: "failure", Message: msg(c.Failure[0])})
			case c.Skipped != nil || c.Status == "notrun" || c.Result == "skipped" || c.Result == "suppressed":
				r.Skipped++
			}
		}
		for _, sub := range s.Suites {
			walk(sub, name)
		}
	}
	if root.XMLName.Local == "testsuite" {
		walk(root.xSuite, "")
	} else {
		for _, s := range root.Suites {
			walk(s, root.Name)
		}
	}
	if r.Tests == 0 {
		return nil, fmt.Errorf("the report contains no test cases")
	}
	if len(r.FailedCases) > 200 {
		r.FailedCases = r.FailedCases[:200]
	}
	return r, nil
}

func msg(f xFail) string {
	m := strings.TrimSpace(f.Message)
	if m == "" {
		m = strings.TrimSpace(f.Body)
	}
	if i := strings.IndexByte(m, '\n'); i > 0 {
		m = m[:i]
	}
	if len(m) > 300 {
		m = clip.Text(m, 300)
	}
	return m
}

func detectTool(raw []byte) string {
	s := string(raw)
	switch {
	case strings.Contains(s, `hostname="tbd"`):
		return "catch2"
	case strings.Contains(s, `status="run"`) || strings.Contains(s, `status="notrun"`):
		return "googletest"
	case strings.Contains(s, `name="pytest"`):
		return "pytest"
	case strings.Contains(s, "playwright") || strings.Contains(s, ".spec.ts"):
		return "playwright"
	}
	return "junit"
}

// Package quality normalizes code-quality and security findings from many tools into one model
// (SARIF and native formats), tracks them per repository and commit with stable fingerprints,
// supports time-boxed suppressions with a written rationale, records coverage, and evaluates
// quality gates that deployments enforce (CAP-CQS-001..013/018).
package quality

import (
	"github.com/aetherion/aetherion/pkg/clip"

	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Finding is one normalized result. Properties keep the tool's own metadata.
type Finding struct {
	Fingerprint    string          `json:"fingerprint"`
	RuleID         string          `json:"rule_id"`
	Level          string          `json:"level"`    // error | warning | note
	Severity       string          `json:"severity"` // critical | high | medium | low | info
	Message        string          `json:"message"`
	File           string          `json:"file"`
	Line           int             `json:"line,omitempty"`
	Column         int             `json:"column,omitempty"`
	Tool           string          `json:"tool"`
	Category       string          `json:"category"`
	Properties     json.RawMessage `json:"properties,omitempty"`
	ToolSuppressed bool            `json:"tool_suppressed,omitempty"`
}

// Parsed is the result of parsing one report.
type Parsed struct {
	Format      string    `json:"format"`
	Tool        string    `json:"tool"`
	ToolVersion string    `json:"tool_version"`
	Findings    []Finding `json:"findings"`
}

// Categories are the finding categories.
var Categories = []string{"sast", "secrets", "sca", "container", "iac", "lint", "format", "runtime", "quality", "fuzzing"}

// DefaultCategory guesses a category from a tool name; the caller can always override it.
func DefaultCategory(tool string) string {
	t := strings.ToLower(tool)
	switch {
	case strings.Contains(t, "gitleaks"), strings.Contains(t, "trufflehog"):
		return "secrets"
	case strings.Contains(t, "osv"), strings.Contains(t, "dependency"), strings.Contains(t, "npm audit"):
		return "sca"
	case strings.Contains(t, "grype"), strings.Contains(t, "trivy"):
		return "container"
	case strings.Contains(t, "checkov"), strings.Contains(t, "tfsec"), strings.Contains(t, "kics"):
		return "iac"
	case strings.Contains(t, "fuzz"):
		return "fuzzing"
	case strings.Contains(t, "sanitizer"), strings.Contains(t, "valgrind"):
		return "runtime"
	case strings.Contains(t, "sonar"):
		return "quality"
	case strings.Contains(t, "eslint"), strings.Contains(t, "ruff"), strings.Contains(t, "golangci"), strings.Contains(t, "clippy"):
		return "lint"
	case slicesContains([]string{"gofmt", "prettier", "black", "rustfmt", "clang-format"}, t):
		return "format"
	}
	return "sast" // semgrep, cppcheck, clang-tidy, clang static analyzer, codeql, gosec, bandit
}

func slicesContains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func levelSeverity(level string) string {
	switch level {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	}
	return "info"
}

func scoreSeverity(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "info"
}

// fingerprint is line-independent so moving code does not make a finding "new".
func fingerprint(tool, rule, file, msg string) string {
	norm := regexp.MustCompile(`\d+`).ReplaceAllString(strings.ToLower(msg), "#")
	h := sha256.Sum256([]byte(strings.ToLower(tool) + "\x00" + rule + "\x00" + file + "\x00" + norm))
	return hex.EncodeToString(h[:16])
}

func finish(p *Parsed, category string) *Parsed {
	if category == "" {
		category = DefaultCategory(p.Tool)
	}
	seen := map[string]int{}
	for i := range p.Findings {
		f := &p.Findings[i]
		f.Tool, f.Category = p.Tool, category
		if category == "secrets" && (f.Severity == "medium" || f.Severity == "low" || f.Severity == "info") {
			f.Severity = "high" // a leaked secret is never minor
		}
		if f.Fingerprint == "" {
			f.Fingerprint = fingerprint(p.Tool, f.RuleID, f.File, f.Message)
		}
		// Identical findings in one file stay distinct.
		seen[f.Fingerprint]++
		if n := seen[f.Fingerprint]; n > 1 {
			f.Fingerprint = fmt.Sprintf("%s-%d", f.Fingerprint, n)
		}
		if len(f.Message) > 2000 {
			f.Message = clip.Text(f.Message, 2000)
		}
	}
	if p.Findings == nil {
		p.Findings = []Finding{}
	}
	return p
}

// ---- SARIF 2.1.0 ----

type sarifLog struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name            string      `json:"name"`
				Version         string      `json:"version"`
				SemanticVersion string      `json:"semanticVersion"`
				Rules           []sarifRule `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex *int   `json:"ruleIndex"`
			Level     string `json:"level"`
			Message   struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine   int `json:"startLine"`
						StartColumn int `json:"startColumn"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Properties          json.RawMessage   `json:"properties"`
			Suppressions        []json.RawMessage `json:"suppressions"`
		} `json:"results"`
	} `json:"runs"`
}

type sarifRule struct {
	ID                   string `json:"id"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties map[string]any `json:"properties"`
}

// ParseSARIF parses a SARIF 2.1.0 log. Severity uses the rule's "security-severity" score when
// the tool provides one (Trivy, Grype, CodeQL, Semgrep), otherwise the result level.
func ParseSARIF(raw []byte, category string) (*Parsed, error) {
	var l sarifLog
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("not SARIF JSON: %v", err)
	}
	if !strings.HasPrefix(l.Version, "2.1") || len(l.Runs) == 0 {
		return nil, fmt.Errorf("expected a SARIF 2.1.0 log with at least one run")
	}
	p := &Parsed{Format: "sarif"}
	for _, run := range l.Runs {
		d := run.Tool.Driver
		if p.Tool == "" {
			p.Tool, p.ToolVersion = strings.ToLower(d.Name), d.Version
			if p.ToolVersion == "" {
				p.ToolVersion = d.SemanticVersion
			}
		}
		rules := map[string]sarifRule{}
		for _, r := range d.Rules {
			rules[r.ID] = r
		}
		for _, res := range run.Results {
			rule, ok := rules[res.RuleID]
			if !ok && res.RuleIndex != nil && *res.RuleIndex < len(d.Rules) {
				rule = d.Rules[*res.RuleIndex]
				if res.RuleID == "" {
					res.RuleID = rule.ID
				}
			}
			level := res.Level
			if level == "" {
				level = rule.DefaultConfiguration.Level
			}
			if level == "" {
				level = "warning" // SARIF default
			}
			f := Finding{RuleID: res.RuleID, Level: level, Severity: levelSeverity(level), Message: res.Message.Text, Properties: res.Properties, ToolSuppressed: len(res.Suppressions) > 0}
			if ss, ok := rule.Properties["security-severity"]; ok {
				var score float64
				switch v := ss.(type) {
				case string:
					score, _ = strconv.ParseFloat(v, 64)
				case float64:
					score = v
				}
				if score > 0 {
					f.Severity = scoreSeverity(score)
				}
			}
			if len(res.Locations) > 0 {
				pl := res.Locations[0].PhysicalLocation
				f.File, f.Line, f.Column = strings.TrimPrefix(pl.ArtifactLocation.URI, "file://"), pl.Region.StartLine, pl.Region.StartColumn
			}
			for _, k := range []string{"primaryLocationLineHash", "commitSha/v1"} {
				if v := res.PartialFingerprints[k]; v != "" && k == "primaryLocationLineHash" {
					f.Fingerprint = fingerprint(p.Tool, f.RuleID, f.File, v)
				}
			}
			p.Findings = append(p.Findings, f)
		}
	}
	return finish(p, category), nil
}

// ---- SonarQube issues API (api/issues/search) ----

// ParseSonarQube parses the JSON returned by SonarQube's api/issues/search.
func ParseSonarQube(raw []byte, category string) (*Parsed, error) {
	var doc struct {
		Issues []struct {
			Key       string `json:"key"`
			Rule      string `json:"rule"`
			Severity  string `json:"severity"`
			Component string `json:"component"`
			Line      int    `json:"line"`
			Message   string `json:"message"`
			Type      string `json:"type"`
			Status    string `json:"status"`
		} `json:"issues"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Issues == nil {
		return nil, fmt.Errorf("expected SonarQube issues JSON with an \"issues\" array")
	}
	p := &Parsed{Format: "sonarqube", Tool: "sonarqube"}
	sev := map[string]string{"BLOCKER": "critical", "CRITICAL": "high", "MAJOR": "medium", "MINOR": "low", "INFO": "info"}
	for _, is := range doc.Issues {
		if is.Status == "CLOSED" || is.Status == "RESOLVED" {
			continue
		}
		file := is.Component
		if _, after, ok := strings.Cut(file, ":"); ok {
			file = after
		}
		level := "warning"
		if is.Severity == "BLOCKER" || is.Severity == "CRITICAL" {
			level = "error"
		} else if is.Severity == "INFO" {
			level = "note"
		}
		props, _ := json.Marshal(map[string]string{"sonar_key": is.Key, "type": is.Type, "severity": is.Severity})
		p.Findings = append(p.Findings, Finding{RuleID: is.Rule, Level: level, Severity: sev[is.Severity], Message: is.Message, File: file, Line: is.Line, Properties: props})
	}
	if category == "" {
		category = "quality"
	}
	return finish(p, category), nil
}

// ---- clang-tidy text output ----

var clangTidyRe = regexp.MustCompile(`^(.+?):(\d+):(\d+): (warning|error): (.+?) \[([\w.,\-]+)\]$`)

// ParseClangTidy parses clang-tidy's diagnostic lines ("file:line:col: warning: msg [check]").
func ParseClangTidy(raw []byte, category string) (*Parsed, error) {
	p := &Parsed{Format: "clang-tidy", Tool: "clang-tidy"}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		m := clangTidyRe.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil {
			continue
		}
		line, _ := strconv.Atoi(m[2])
		col, _ := strconv.Atoi(m[3])
		f := Finding{RuleID: m[6], Level: m[4], Severity: levelSeverity(m[4]), Message: m[5], File: m[1], Line: line, Column: col}
		if strings.HasPrefix(m[6], "clang-analyzer-") || strings.HasPrefix(m[6], "bugprone-") || strings.HasPrefix(m[6], "cert-") {
			f.Severity = "high"
		}
		p.Findings = append(p.Findings, f)
	}
	if len(p.Findings) == 0 && !bytes.Contains(raw, []byte("warnings generated")) && len(bytes.TrimSpace(raw)) > 0 {
		return nil, fmt.Errorf("no clang-tidy diagnostics found")
	}
	return finish(p, category), nil
}

// ---- sanitizers (ASan, TSan, LSan, UBSan) ----

var (
	sanErrRe = regexp.MustCompile(`==\d+==ERROR: (AddressSanitizer|LeakSanitizer|MemorySanitizer): ([\w\-]+)(.*)`)
	tsanRe   = regexp.MustCompile(`WARNING: ThreadSanitizer: ([\w ]+?)(?: \(pid=\d+\))?$`)
	ubsanRe  = regexp.MustCompile(`^(.+?):(\d+):(\d+): runtime error: (.+)$`)
	frameRe  = regexp.MustCompile(`#\d+ 0x[0-9a-f]+ in (\S+) (.+?):(\d+)(?::(\d+))?$`)
)

// ParseSanitizer parses AddressSanitizer, LeakSanitizer, ThreadSanitizer and
// UndefinedBehaviorSanitizer reports from test output. Each report becomes one finding located
// at its first stack frame with a source file.
func ParseSanitizer(raw []byte, category string) (*Parsed, error) {
	p := &Parsed{Format: "sanitizer", Tool: "sanitizer"}
	lines := strings.Split(string(raw), "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		var f *Finding
		switch {
		case sanErrRe.MatchString(l):
			m := sanErrRe.FindStringSubmatch(l)
			f = &Finding{RuleID: strings.ToLower(m[1]) + "/" + m[2], Level: "error", Severity: "high", Message: m[1] + ": " + m[2] + m[3]}
		case tsanRe.MatchString(l):
			m := tsanRe.FindStringSubmatch(l)
			f = &Finding{RuleID: "threadsanitizer/" + strings.ReplaceAll(m[1], " ", "-"), Level: "error", Severity: "high", Message: "ThreadSanitizer: " + m[1]}
		case ubsanRe.MatchString(l):
			m := ubsanRe.FindStringSubmatch(l)
			line, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			p.Findings = append(p.Findings, Finding{RuleID: "ubsan/runtime-error", Level: "error", Severity: "medium", Message: m[4], File: m[1], Line: line, Column: col})
			continue
		default:
			continue
		}
		for j := i + 1; j < len(lines) && j < i+40; j++ {
			if fm := frameRe.FindStringSubmatch(strings.TrimSpace(lines[j])); fm != nil && !strings.Contains(fm[2], "compiler-rt") && !strings.HasPrefix(fm[2], "/usr/") {
				f.File, f.Line = fm[2], atoi(fm[3])
				f.Column = atoi(fm[4])
				f.Message += " in " + fm[1]
				break
			}
		}
		p.Findings = append(p.Findings, *f)
	}
	// A run with no sanitizer report is a clean run: it is recorded so it replaces an
	// earlier failing run of the same tool.
	return finish(p, category), nil
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// ---- Valgrind (--xml=yes) ----

// ParseValgrind parses Valgrind Memcheck XML output.
func ParseValgrind(raw []byte, category string) (*Parsed, error) {
	var doc struct {
		XMLName  xml.Name `xml:"valgrindoutput"`
		Protocol string   `xml:"protocolversion"`
		Tool     string   `xml:"tool"`
		Errors   []struct {
			Kind  string `xml:"kind"`
			What  string `xml:"what"`
			XWhat struct {
				Text string `xml:"text"`
			} `xml:"xwhat"`
			Stack struct {
				Frames []struct {
					Fn   string `xml:"fn"`
					Dir  string `xml:"dir"`
					File string `xml:"file"`
					Line int    `xml:"line"`
				} `xml:"frame"`
			} `xml:"stack"`
		} `xml:"error"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not Valgrind XML: %v", err)
	}
	p := &Parsed{Format: "valgrind", Tool: "valgrind", ToolVersion: doc.Tool}
	for _, e := range doc.Errors {
		msg := e.What
		if msg == "" {
			msg = e.XWhat.Text
		}
		f := Finding{RuleID: "valgrind/" + e.Kind, Level: "error", Severity: "high", Message: msg}
		if strings.HasPrefix(e.Kind, "Leak_PossiblyLost") || strings.HasPrefix(e.Kind, "Leak_StillReachable") {
			f.Level, f.Severity = "warning", "low"
		} else if strings.HasPrefix(e.Kind, "Leak_") {
			f.Severity = "medium"
		}
		for _, fr := range e.Stack.Frames {
			if fr.File != "" {
				f.File, f.Line = fr.File, fr.Line
				f.Message += " in " + fr.Fn
				break
			}
		}
		p.Findings = append(p.Findings, f)
	}
	return finish(p, category), nil
}

// ---- formatter "list different" output ----

// ParseFormatList turns the file list of a formatter check (gofmt -l, prettier
// --list-different or --check, black --check, ruff format --check, rustfmt --check -l,
// clang-format --dry-run file list) into one finding per unformatted file.
func ParseFormatList(raw []byte, tool string) (*Parsed, error) {
	tool = strings.ToLower(strings.TrimSpace(tool))
	if !slicesContains([]string{"gofmt", "prettier", "black", "ruff", "rustfmt", "clang-format"}, tool) {
		return nil, fmt.Errorf("formatter must be gofmt, prettier, black, ruff, rustfmt or clang-format")
	}
	p := &Parsed{Format: "format-list", Tool: tool}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		for _, pre := range []string{"[warn] ", "would reformat ", "Would reformat: ", "Diff in "} {
			l = strings.TrimPrefix(l, pre)
		}
		if l == "" || strings.Contains(l, " ") && !strings.Contains(l, "/") || strings.HasPrefix(l, "Oh no") || strings.HasPrefix(l, "All done") || strings.Contains(l, "files would be") || strings.Contains(l, "Code style issues") {
			continue
		}
		if i := strings.Index(l, " at line"); i > 0 { // rustfmt "Diff in path at line N:"
			l = l[:i]
		}
		l = strings.TrimSuffix(l, ":")
		p.Findings = append(p.Findings, Finding{RuleID: tool + "/unformatted", Level: "warning", Severity: "low", Message: "file is not formatted with " + tool, File: l})
	}
	return finish(p, "format"), nil
}

// Parse dispatches on format.
func Parse(format, tool, category string, raw []byte) (*Parsed, error) {
	if category != "" && !slicesContains(Categories, category) {
		return nil, fmt.Errorf("category must be one of %s", strings.Join(Categories, ", "))
	}
	switch format {
	case "", "sarif":
		return ParseSARIF(raw, category)
	case "sonarqube":
		return ParseSonarQube(raw, category)
	case "clang-tidy":
		return ParseClangTidy(raw, category)
	case "sanitizer":
		return ParseSanitizer(raw, category)
	case "valgrind":
		return ParseValgrind(raw, category)
	case "format-list":
		return ParseFormatList(raw, tool)
	case "fuzz", "go-fuzz", "libfuzzer":
		p, err := ParseFuzz(raw, category)
		if err == nil && format != "fuzz" && p.Format != format {
			return nil, fmt.Errorf("output is %s, not %s", p.Format, format)
		}
		return p, err
	}
	return nil, fmt.Errorf("format must be sarif, sonarqube, clang-tidy, sanitizer, valgrind, format-list, fuzz, go-fuzz or libfuzzer")
}

package quality

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// ---- fuzzing results (CAP-CQS-015) ----
//
// ParseFuzz reads the console output of Go native fuzzing (go test -fuzz) or of a libFuzzer
// binary (-fsanitize=fuzzer, usually with AddressSanitizer or UBSan). Each crash becomes a
// finding located at the first stack frame in the project's own code, with the fuzz target,
// the reproducer file the fuzzer wrote and the run statistics as properties. The crashing
// input itself is never stored. A run without a crash is a clean run with no findings, so it
// replaces an earlier failing run of the same tool.

var (
	goFuzzLineRe   = regexp.MustCompile(`^fuzz: elapsed: (\d+)s, (?:execs: (\d+) \(\d+/sec\), new interesting: \d+ \(total: (\d+)\)|gathering baseline)`)
	goFailRe       = regexp.MustCompile(`^--- FAIL: (Fuzz\w*)`)
	goMsgRe        = regexp.MustCompile(`^\s+[\w.\-]+\.go:\d+: (.+)$`)
	goFrameFuncRe  = regexp.MustCompile(`^\s+([\w./\-]+\.[\w.*()\[\]]+)\(.*\)$`)
	goFrameFileRe  = regexp.MustCompile(`^\s+(/.+\.go):(\d+)(?: \+0x[0-9a-f]+)?$`)
	goInputRe      = regexp.MustCompile(`Failing input written to (\S+)`)
	goHungRe       = regexp.MustCompile(`fuzzing process (hung or terminated unexpectedly[^\n]*)`)
	lfErrRe        = regexp.MustCompile(`==\d+==\s?ERROR: (AddressSanitizer|LeakSanitizer|MemorySanitizer|UndefinedBehaviorSanitizer|libFuzzer): ([\w\-]+)( signal)?`)
	lfArtifactRe   = regexp.MustCompile(`Test unit written to (\S+)`)
	lfDoneRe       = regexp.MustCompile(`^Done (\d+) runs in (\d+) second`)
	lfStatRe       = regexp.MustCompile(`^#(\d+)\s+\w+\s+cov: (\d+)`)
	lfUBSanRe      = regexp.MustCompile(`^(.+?):(\d+):(\d+): runtime error: (.+)$`)
	digitsRe       = regexp.MustCompile(`\d+`)
	goRuntimeFrame = regexp.MustCompile(`/src/(runtime|testing|reflect|internal|sync)/|/go\d*(\.\d+)*/src/|/pkg/mod/golang.org/toolchain`)
)

func lfSkipFrame(fn, file string) bool {
	return strings.HasPrefix(fn, "__asan") || strings.HasPrefix(fn, "__interceptor") || strings.HasPrefix(fn, "__sanitizer") ||
		strings.HasPrefix(fn, "fuzzer::") || strings.HasPrefix(fn, "__libc") || fn == "main" || fn == "_start" ||
		strings.HasPrefix(file, "/usr/") || strings.Contains(file, "compiler-rt") || strings.Contains(file, "csu/") || strings.HasPrefix(file, "(")
}

func fuzzProps(m map[string]any) json.RawMessage {
	b, _ := json.Marshal(m)
	return b
}

// ParseFuzz parses Go fuzzing or libFuzzer output.
func ParseFuzz(raw []byte, category string) (*Parsed, error) {
	text := string(raw)
	switch {
	case strings.Contains(text, "fuzz: elapsed:") || goFailRe.MatchString(firstMatchLine(text, "--- FAIL: Fuzz")):
		return finish(parseGoFuzz(text), category), nil
	case strings.Contains(text, "INFO: Seed:") || strings.Contains(text, "Test unit written to") || lfDoneRe.MatchString(firstMatchLine(text, "Done ")):
		return finish(parseLibFuzzer(text), category), nil
	}
	return nil, fmt.Errorf("not Go fuzzing (go test -fuzz) or libFuzzer output")
}

func firstMatchLine(text, prefix string) string {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), prefix) {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

func parseGoFuzz(text string) *Parsed {
	p := &Parsed{Format: "go-fuzz", Tool: "go-fuzz"}
	var elapsed, execs, corpus string
	lines := strings.Split(text, "\n")
	for _, l := range lines {
		if m := goFuzzLineRe.FindStringSubmatch(l); m != nil {
			elapsed = m[1]
			if m[2] != "" {
				execs, corpus = m[2], m[3]
			}
		}
	}
	for i := 0; i < len(lines); i++ {
		m := goFailRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		target := m[1]
		f := Finding{RuleID: "go-fuzz/failure", Level: "error", Severity: "medium"}
		var input, fn string
		end := len(lines)
		for j := i + 1; j < len(lines); j++ {
			if goFailRe.MatchString(lines[j]) || strings.HasPrefix(lines[j], "FAIL") || strings.HasPrefix(lines[j], "ok ") {
				end = j
				break
			}
		}
		for j := i + 1; j < end; j++ {
			l := lines[j]
			if f.Message == "" {
				if mm := goMsgRe.FindStringSubmatch(l); mm != nil {
					f.Message = mm[1]
					if strings.HasPrefix(mm[1], "panic: ") {
						f.RuleID, f.Severity = "go-fuzz/panic", "high"
					}
					continue
				}
				if mm := goHungRe.FindStringSubmatch(l); mm != nil {
					f.Message, f.RuleID = "fuzzing process "+mm[1], "go-fuzz/hang"
				}
			}
			if mm := goFrameFuncRe.FindStringSubmatch(l); mm != nil && f.File == "" && j+1 < end {
				if fm := goFrameFileRe.FindStringSubmatch(lines[j+1]); fm != nil && !goRuntimeFrame.MatchString(fm[1]) && !strings.HasPrefix(mm[1], "testing.") {
					f.File, f.Line, fn = fm[1], atoi(fm[2]), mm[1]
				}
			}
			if mm := goInputRe.FindStringSubmatch(l); mm != nil {
				input = mm[1]
			}
		}
		if f.Message == "" {
			f.Message = target + " failed"
		}
		if fn != "" {
			f.Message += " in " + fn
		}
		f.Message = target + ": " + f.Message
		norm := digitsRe.ReplaceAllString(f.Message, "N")
		f.Fingerprint = fingerprint(p.Tool, f.RuleID, fmt.Sprintf("%s:%d", f.File, f.Line), target+" "+norm)
		f.Properties = fuzzProps(map[string]any{"fuzz_target": target, "reproducer": input, "execs": execs, "elapsed_s": elapsed, "corpus_entries": corpus, "function": fn})
		p.Findings = append(p.Findings, f)
		i = end - 1
	}
	return p
}

func parseLibFuzzer(text string) *Parsed {
	p := &Parsed{Format: "libfuzzer", Tool: "libfuzzer"}
	lines := strings.Split(text, "\n")
	var runs, secs, cov, artifact string
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if m := lfDoneRe.FindStringSubmatch(t); m != nil {
			runs, secs = m[1], m[2]
		}
		if m := lfStatRe.FindStringSubmatch(t); m != nil {
			runs, cov = m[1], m[2]
		}
		if m := lfArtifactRe.FindStringSubmatch(t); m != nil {
			artifact = m[1]
		}
	}
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		var f *Finding
		if m := lfErrRe.FindStringSubmatch(t); m != nil {
			kind := m[2]
			sev := "high"
			switch {
			case m[1] == "LeakSanitizer" || kind == "timeout" || kind == "out-of-memory" || kind == "fuzz" || kind == "malloc":
				sev = "medium"
			case strings.Contains(kind, "use-after-free") || strings.Contains(kind, "double-free"):
				sev = "critical"
			}
			f = &Finding{RuleID: "libfuzzer/" + strings.ToLower(m[1]) + "/" + kind, Level: "error", Severity: sev, Message: m[1] + ": " + m[2] + m[3]}
			// a WRITE access on the next line makes a memory error critical
			if i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "WRITE of size") && sev == "high" {
				f.Severity = "critical"
			}
		} else if m := lfUBSanRe.FindStringSubmatch(t); m != nil && !strings.HasPrefix(m[1], "/usr/") {
			f = &Finding{RuleID: "libfuzzer/ubsan/runtime-error", Level: "error", Severity: "medium", Message: "runtime error: " + m[4], File: m[1], Line: atoi(m[2]), Column: atoi(m[3])}
		}
		if f == nil {
			continue
		}
		var fn string
		if f.File == "" {
			for j := i + 1; j < len(lines) && j < i+60; j++ {
				fm := frameRe.FindStringSubmatch(strings.TrimSpace(lines[j]))
				if fm == nil {
					if strings.HasPrefix(strings.TrimSpace(lines[j]), "SUMMARY:") {
						break
					}
					continue
				}
				if lfSkipFrame(fm[1], fm[2]) {
					continue
				}
				f.File, f.Line, f.Column, fn = fm[2], atoi(fm[3]), atoi(fm[4]), fm[1]
				break
			}
		}
		if fn != "" {
			f.Message += " in " + fn
		}
		f.Fingerprint = fingerprint(p.Tool, f.RuleID, fmt.Sprintf("%s:%d", f.File, f.Line), digitsRe.ReplaceAllString(f.Message, "N"))
		f.Properties = fuzzProps(map[string]any{"reproducer": artifact, "runs": runs, "elapsed_s": secs, "coverage": cov, "function": fn})
		p.Findings = append(p.Findings, *f)
		break // libFuzzer stops at the first crash; later reports describe the same input
	}
	return p
}

var (
	lfHexDumpRe = regexp.MustCompile(`^(0x[0-9a-fA-F]{1,2},)*0x[0-9a-fA-F]{1,2},?$`)
)

// RedactFuzzInput removes the crashing input that libFuzzer prints after a crash (a hex dump,
// the same bytes as an escaped string, and a Base64 line), keeping the rest of the report.
func RedactFuzzInput(raw []byte) []byte {
	lines := strings.Split(string(raw), "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		switch {
		case t != "" && lfHexDumpRe.MatchString(t):
			out = append(out, "[crashing input redacted by AETHERION]")
			if i+1 < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i+1]), "artifact_prefix") && !strings.HasPrefix(strings.TrimSpace(lines[i+1]), "Base64:") {
				i++ // the escaped-string rendering of the same bytes
			}
		case strings.HasPrefix(t, "Base64: "):
			out = append(out, "Base64: [redacted]")
		default:
			out = append(out, lines[i])
		}
	}
	return []byte(strings.Join(out, "\n"))
}

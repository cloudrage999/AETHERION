// Package profile reads CPU profiles from Linux perf (`perf script` text, with or without
// call graphs) and from folded stacks (one "a;b;c count" line per stack, as produced by
// stackcollapse tools), and summarizes them: hottest functions by self and total samples,
// and the heaviest stacks for a flame graph (CAP-INT-076).
package profile

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Profile is a parsed profile: folded stacks (root first) with sample counts.
type Profile struct {
	Format  string           `json:"format"`
	Event   string           `json:"event,omitempty"`
	Samples int64            `json:"samples"`
	Stacks  map[string]int64 `json:"-"`
	Comms   map[string]int64 `json:"comms,omitempty"`
}

// header matches a perf script sample line: "comm pid [cpu] time: period event:".
var header = regexp.MustCompile(`^(\S.*?)\s+(\d+)(?:/\d+)?\s+(?:\[\d+\]\s+)?[\d.]+:\s+(?:(\d+)\s+)?(\S+)\s*(.*)$`)

// frame matches a call-graph line: "\t addr sym+off (dso)".
var frame = regexp.MustCompile(`^\s+[0-9a-f]+\s+(.+?)\s+\((.*)\)\s*$`)

func symbol(sym, dso string) string {
	if i := strings.LastIndex(sym, "+0x"); i > 0 {
		sym = sym[:i]
	}
	if sym == "[unknown]" || sym == "" {
		if dso == "" || dso == "[unknown]" {
			return "[unknown]"
		}
		return "[" + dso[strings.LastIndex(dso, "/")+1:] + "]"
	}
	return strings.ReplaceAll(sym, ";", ":")
}

// ParsePerfScript reads `perf script` output.
func ParsePerfScript(raw []byte) (*Profile, error) {
	p := &Profile{Format: "perf-script", Stacks: map[string]int64{}, Comms: map[string]int64{}}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var frames []string
	var comm string
	inSample := false
	flush := func() {
		if !inSample {
			return
		}
		if len(frames) == 0 {
			frames = []string{"[unknown]"}
		}
		// perf prints the leaf first; folded stacks are root first.
		for i, j := 0, len(frames)-1; i < j; i, j = i+1, j-1 {
			frames[i], frames[j] = frames[j], frames[i]
		}
		p.Stacks[comm+";"+strings.Join(frames, ";")]++
		p.Comms[comm]++
		p.Samples++
		frames, inSample = nil, false
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if m := frame.FindStringSubmatch(line); m != nil && inSample {
			frames = append(frames, symbol(m[1], m[2]))
			continue
		}
		if m := header.FindStringSubmatch(line); m != nil {
			flush()
			inSample, comm = true, strings.ReplaceAll(strings.TrimSpace(m[1]), ";", ":")
			if p.Event == "" {
				p.Event, _, _ = strings.Cut(m[4], ":")
			}
			// Without call graphs the sampled IP and symbol follow on the same line.
			if rest := strings.Fields(m[5]); len(rest) >= 2 {
				dso := ""
				if l := rest[len(rest)-1]; strings.HasPrefix(l, "(") {
					dso = strings.Trim(l, "()")
				}
				frames = append(frames, symbol(rest[1], dso))
			}
			continue
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if p.Samples == 0 {
		return nil, errors.New("no samples found; expected `perf script` output")
	}
	return p, nil
}

// ParseFolded reads folded stacks.
func ParseFolded(raw []byte) (*Profile, error) {
	p := &Profile{Format: "folded", Stacks: map[string]int64{}}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		if i <= 0 {
			return nil, fmt.Errorf("line %d: expected \"stack count\"", n)
		}
		c, err := strconv.ParseInt(line[i+1:], 10, 64)
		if err != nil || c < 0 {
			return nil, fmt.Errorf("line %d: invalid count", n)
		}
		p.Stacks[line[:i]] += c
		p.Samples += c
	}
	if p.Samples == 0 {
		return nil, errors.New("no samples found")
	}
	return p, sc.Err()
}

// Parse dispatches on format: perf-script (default) or folded.
func Parse(format string, raw []byte) (*Profile, error) {
	switch format {
	case "", "perf-script", "perf":
		return ParsePerfScript(raw)
	case "folded":
		return ParseFolded(raw)
	}
	return nil, fmt.Errorf("format must be perf-script or folded")
}

// Func is one function's share of the samples.
type Func struct {
	Name     string  `json:"name"`
	Self     int64   `json:"self"`
	Total    int64   `json:"total"`
	SelfPct  float64 `json:"self_pct"`
	TotalPct float64 `json:"total_pct"`
}

// Stack is one folded stack.
type Stack struct {
	Stack   string `json:"stack"`
	Samples int64  `json:"samples"`
}

// Summary is what is stored and compared.
type Summary struct {
	Format    string  `json:"format"`
	Event     string  `json:"event,omitempty"`
	Samples   int64   `json:"samples"`
	Functions []Func  `json:"functions"` // by self samples, at most 50
	Stacks    []Stack `json:"stacks"`    // heaviest first, at most maxStacks
	Truncated bool    `json:"stacks_truncated"`
}

func pct(n, d int64) float64 { return math.Round(float64(n)/float64(d)*10000) / 100 }

// Summarize computes the hottest functions and keeps the heaviest stacks.
func (p *Profile) Summarize(maxStacks int) Summary {
	self, total := map[string]int64{}, map[string]int64{}
	stacks := make([]Stack, 0, len(p.Stacks))
	for st, c := range p.Stacks {
		fr := strings.Split(st, ";")
		start := 0
		if p.Format == "perf-script" && len(fr) > 1 {
			start = 1 // the first element is the command name
		}
		self[fr[len(fr)-1]] += c
		seen := map[string]bool{}
		for _, f := range fr[start:] {
			if !seen[f] {
				total[f] += c
				seen[f] = true
			}
		}
		stacks = append(stacks, Stack{st, c})
	}
	var funcs []Func
	for f, t := range total {
		funcs = append(funcs, Func{Name: f, Self: self[f], Total: t, SelfPct: pct(self[f], p.Samples), TotalPct: pct(t, p.Samples)})
	}
	sort.Slice(funcs, func(i, j int) bool {
		if funcs[i].Self != funcs[j].Self {
			return funcs[i].Self > funcs[j].Self
		}
		if funcs[i].Total != funcs[j].Total {
			return funcs[i].Total > funcs[j].Total
		}
		return funcs[i].Name < funcs[j].Name
	})
	if len(funcs) > 50 {
		funcs = funcs[:50]
	}
	sort.Slice(stacks, func(i, j int) bool {
		if stacks[i].Samples != stacks[j].Samples {
			return stacks[i].Samples > stacks[j].Samples
		}
		return stacks[i].Stack < stacks[j].Stack
	})
	s := Summary{Format: p.Format, Event: p.Event, Samples: p.Samples, Functions: funcs, Stacks: stacks}
	if len(stacks) > maxStacks {
		s.Stacks, s.Truncated = stacks[:maxStacks], true
	}
	return s
}

// Change is a function whose self share moved between two profiles.
type Change struct {
	Name       string  `json:"name"`
	BeforePct  float64 `json:"before_pct"`
	AfterPct   float64 `json:"after_pct"`
	DeltaPoint float64 `json:"delta_points"`
}

// Compare lists functions whose self share grew or shrank by at least minPoints
// percentage points, largest growth first.
func Compare(before, after Summary, minPoints float64) []Change {
	b := map[string]float64{}
	for _, f := range before.Functions {
		b[f.Name] = f.SelfPct
	}
	a := map[string]float64{}
	for _, f := range after.Functions {
		a[f.Name] = f.SelfPct
	}
	names := map[string]bool{}
	for n := range a {
		names[n] = true
	}
	for n := range b {
		names[n] = true
	}
	var out []Change
	for n := range names {
		d := math.Round((a[n]-b[n])*100) / 100
		if math.Abs(d) >= minPoints {
			out = append(out, Change{Name: n, BeforePct: b[n], AfterPct: a[n], DeltaPoint: d})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeltaPoint != out[j].DeltaPoint {
			return out[i].DeltaPoint > out[j].DeltaPoint
		}
		return out[i].Name < out[j].Name
	})
	return out
}

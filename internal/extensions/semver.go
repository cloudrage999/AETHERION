package extensions

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Version is a semantic version (MAJOR.MINOR.PATCH[-PRERELEASE]); build metadata is dropped.
type Version struct {
	Major, Minor, Patch int
	Pre                 string
}

func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	return s
}

// ParseVersion parses a full semantic version.
func ParseVersion(s string) (Version, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var v Version
	core := s
	if i := strings.IndexByte(s, '-'); i >= 0 {
		core, v.Pre = s[:i], s[i+1:]
		if v.Pre == "" {
			return v, fmt.Errorf("invalid version %q", s)
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("invalid version %q: want MAJOR.MINOR.PATCH", s)
	}
	nums := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || (len(p) > 1 && p[0] == '0') {
			return v, fmt.Errorf("invalid version %q", s)
		}
		nums[i] = n
	}
	v.Major, v.Minor, v.Patch = nums[0], nums[1], nums[2]
	return v, nil
}

// Compare orders versions; a prerelease sorts before its release.
func Compare(a, b Version) int {
	for _, d := range []int{a.Major - b.Major, a.Minor - b.Minor, a.Patch - b.Patch} {
		if d != 0 {
			if d < 0 {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.Pre == b.Pre:
		return 0
	case a.Pre == "":
		return 1
	case b.Pre == "":
		return -1
	}
	return comparePre(a.Pre, b.Pre)
}

func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		an, aerr := strconv.Atoi(as[i])
		bn, berr := strconv.Atoi(bs[i])
		switch {
		case aerr == nil && berr == nil:
			if an != bn {
				if an < bn {
					return -1
				}
				return 1
			}
		case aerr == nil:
			return -1
		case berr == nil:
			return 1
		default:
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

type bound struct {
	op string // >=, >, <, <=, =
	v  Version
}

// Constraint is a set of alternatives (||), each a conjunction of bounds.
type Constraint struct {
	raw  string
	alts [][]bound
}

func (c Constraint) String() string { return c.raw }

// partial parses "1", "1.2", "1.2.3", with x/* wildcards; it reports how many parts were given.
func partial(s string) (Version, int, error) {
	s = strings.TrimPrefix(s, "v")
	var v Version
	if s == "*" || s == "x" || s == "X" || s == "" {
		return v, 0, nil
	}
	core := s
	if i := strings.IndexByte(s, '-'); i >= 0 {
		core, v.Pre = s[:i], s[i+1:]
	}
	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return v, 0, fmt.Errorf("invalid version %q", s)
	}
	n := 0
	for i, p := range parts {
		if p == "x" || p == "X" || p == "*" {
			break
		}
		x, err := strconv.Atoi(p)
		if err != nil || x < 0 {
			return v, 0, fmt.Errorf("invalid version %q", s)
		}
		switch i {
		case 0:
			v.Major = x
		case 1:
			v.Minor = x
		case 2:
			v.Patch = x
		}
		n++
	}
	return v, n, nil
}

// ParseConstraint parses npm/Cargo-style ranges: "^1.2", "~1.2.3", ">=1.0.0 <2", "1.x", "*",
// "=1.2.3", "1.2.3" (exact) and alternatives joined by "||".
func ParseConstraint(s string) (Constraint, error) {
	c := Constraint{raw: strings.TrimSpace(s)}
	for _, alt := range strings.Split(c.raw, "||") {
		var bs []bound
		fields := strings.Fields(alt)
		if len(fields) == 0 {
			fields = []string{"*"}
		}
		for _, f := range fields {
			op := ""
			for _, p := range []string{">=", "<=", ">", "<", "=", "^", "~"} {
				if strings.HasPrefix(f, p) {
					op, f = p, strings.TrimSpace(f[len(p):])
					break
				}
			}
			v, n, err := partial(f)
			if err != nil {
				return c, err
			}
			next := func(n int) Version { // the first version above the given precision
				switch n {
				case 1:
					return Version{Major: v.Major + 1}
				case 2:
					return Version{Major: v.Major, Minor: v.Minor + 1}
				}
				return Version{Major: v.Major, Minor: v.Minor, Patch: v.Patch + 1}
			}
			switch op {
			case "^":
				if n == 0 {
					continue
				}
				var hi Version
				switch {
				case v.Major > 0 || n == 1:
					hi = Version{Major: v.Major + 1}
				case v.Minor > 0 || n == 2:
					hi = Version{Minor: v.Minor + 1}
				default:
					hi = Version{Patch: v.Patch + 1}
				}
				bs = append(bs, bound{">=", v}, bound{"<", hi})
			case "~":
				if n == 0 {
					continue
				}
				hi := next(min(n, 2))
				if n == 1 {
					hi = next(1)
				}
				bs = append(bs, bound{">=", v}, bound{"<", hi})
			case "", "=":
				switch n {
				case 0:
				case 3:
					bs = append(bs, bound{"=", v})
				default:
					bs = append(bs, bound{">=", v}, bound{"<", next(n)})
				}
			case ">", "<=":
				if n < 3 && n > 0 { // >1.2 means >=1.3.0; <=1.2 means <1.3.0
					if op == ">" {
						bs = append(bs, bound{">=", next(n)})
					} else {
						bs = append(bs, bound{"<", next(n)})
					}
					continue
				}
				bs = append(bs, bound{op, v})
			default:
				bs = append(bs, bound{op, v})
			}
		}
		c.alts = append(c.alts, bs)
	}
	return c, nil
}

// Allows reports whether v satisfies the constraint. Prereleases only match a bound that names
// a prerelease of the same MAJOR.MINOR.PATCH (as npm does).
func (c Constraint) Allows(v Version) bool {
	for _, alt := range c.alts {
		ok := true
		preOK := v.Pre == ""
		for _, b := range alt {
			cmp := Compare(v, b.v)
			switch b.op {
			case ">=":
				ok = ok && cmp >= 0
			case ">":
				ok = ok && cmp > 0
			case "<":
				ok = ok && cmp < 0
			case "<=":
				ok = ok && cmp <= 0
			case "=":
				ok = ok && cmp == 0
			}
			if b.v.Pre != "" && b.v.Major == v.Major && b.v.Minor == v.Minor && b.v.Patch == v.Patch {
				preOK = true
			}
		}
		if ok && preOK {
			return true
		}
	}
	return false
}

// Highest returns the highest version allowed by every constraint, or false.
func Highest(versions []Version, cs ...Constraint) (Version, bool) {
	sorted := append([]Version{}, versions...)
	sort.Slice(sorted, func(i, j int) bool { return Compare(sorted[i], sorted[j]) > 0 })
	for _, v := range sorted {
		all := true
		for _, c := range cs {
			if !c.Allows(v) {
				all = false
				break
			}
		}
		if all {
			return v, true
		}
	}
	return Version{}, false
}

// ---- Dependency resolution (CAP-EXT-005) ----

// Candidate is a published version available for resolution.
type Candidate struct {
	Version Version
	Digest  string
	Deps    map[string]string // package -> constraint
}

// Locked is one resolved package in a lockfile.
type Locked struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// Resolve picks a version for root and its transitive dependencies such that every constraint
// holds, preferring the highest versions, with backtracking. pinned forces versions already
// installed. The result is sorted by name.
func Resolve(root string, rootConstraint string, catalog map[string][]Candidate, pinned map[string]Version) ([]Locked, error) {
	type req struct {
		name string
		c    Constraint
		from string
	}
	rc, err := ParseConstraint(rootConstraint)
	if err != nil {
		return nil, err
	}
	chosen := map[string]Candidate{}
	var solve func(queue []req, constraints map[string][]req, depth int) error
	solve = func(queue []req, constraints map[string][]req, depth int) error {
		if depth > 200 {
			return fmt.Errorf("dependency graph too deep")
		}
		if len(queue) == 0 {
			return nil
		}
		r := queue[0]
		rest := queue[1:]
		cons := append(append([]req{}, constraints[r.name]...), r)
		nc := map[string][]req{}
		for k, v := range constraints {
			nc[k] = v
		}
		nc[r.name] = cons
		if cur, ok := chosen[r.name]; ok {
			if !r.c.Allows(cur.Version) {
				return fmt.Errorf("%s %s (required by %s) conflicts with %s chosen earlier", r.name, r.c, r.from, cur.Version)
			}
			return solve(rest, nc, depth+1)
		}
		cands := catalog[r.name]
		if len(cands) == 0 {
			return fmt.Errorf("%s (required by %s) is not available", r.name, r.from)
		}
		sorted := append([]Candidate{}, cands...)
		sort.Slice(sorted, func(i, j int) bool { return Compare(sorted[i].Version, sorted[j].Version) > 0 })
		var lastErr error
		for _, cand := range sorted {
			if p, ok := pinned[r.name]; ok && Compare(p, cand.Version) != 0 {
				continue
			}
			fits := true
			for _, x := range cons {
				if !x.c.Allows(cand.Version) {
					fits = false
					break
				}
			}
			if !fits {
				continue
			}
			snapshot := map[string]Candidate{}
			for k, v := range chosen {
				snapshot[k] = v
			}
			chosen[r.name] = cand
			next := append([]req{}, rest...)
			names := make([]string, 0, len(cand.Deps))
			for n := range cand.Deps {
				names = append(names, n)
			}
			sort.Strings(names)
			ok := true
			for _, n := range names {
				dc, err := ParseConstraint(cand.Deps[n])
				if err != nil {
					ok, lastErr = false, fmt.Errorf("%s %s: bad constraint for %s: %v", r.name, cand.Version, n, err)
					break
				}
				next = append(next, req{n, dc, r.name + "@" + cand.Version.String()})
			}
			if ok {
				if err := solve(next, nc, depth+1); err == nil {
					return nil
				} else {
					lastErr = err
				}
			}
			chosen = snapshot // undo everything this attempt chose
		}
		if lastErr == nil {
			if p, ok := pinned[r.name]; ok {
				lastErr = fmt.Errorf("%s is installed at %s, which does not satisfy %s (required by %s)", r.name, p, r.c, r.from)
			} else {
				lastErr = fmt.Errorf("no version of %s satisfies %s (required by %s)", r.name, r.c, r.from)
			}
		}
		return lastErr
	}
	if err := solve([]req{{root, rc, "request"}}, map[string][]req{}, 0); err != nil {
		return nil, err
	}
	out := make([]Locked, 0, len(chosen))
	for n, c := range chosen {
		out = append(out, Locked{Name: n, Version: c.Version.String(), Digest: c.Digest})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

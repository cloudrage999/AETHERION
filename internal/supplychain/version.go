package supplychain

import (
	"strconv"
	"strings"
)

// CompareVersions compares two versions in a semver-like way: an optional leading "v" is
// ignored, numeric segments compare as numbers, and a pre-release ("-rc1") sorts before the
// release. Build metadata ("+...") is ignored. For ecosystems with their own ordering rules
// (PyPI epochs, Maven qualifiers, Debian revisions) this is an approximation.
func CompareVersions(a, b string) int {
	norm := func(v string) (string, string) {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		v, _, _ = strings.Cut(v, "+")
		core, pre, _ := strings.Cut(v, "-")
		return core, pre
	}
	ac, ap := norm(a)
	bc, bp := norm(b)
	if c := compareSegments(ac, bc); c != 0 {
		return c
	}
	switch {
	case ap == bp:
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	return compareSegments(ap, bp)
}

func compareSegments(a, b string) int {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	}
	as, bs := split(a), split(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		if x == y {
			continue
		}
		xn, xerr := strconv.ParseUint(x, 10, 64)
		yn, yerr := strconv.ParseUint(y, 10, 64)
		switch {
		case x == "" && yerr == nil:
			if yn == 0 {
				continue
			}
			return -1
		case y == "" && xerr == nil:
			if xn == 0 {
				continue
			}
			return 1
		case x == "":
			return -1
		case y == "":
			return 1
		case xerr == nil && yerr == nil:
			if xn < yn {
				return -1
			}
			if xn > yn {
				return 1
			}
		case xerr == nil: // semver: numeric identifiers sort before alphanumeric ones
			return -1
		case yerr == nil:
			return 1
		default:
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// RangeEvent is one OSV range event.
type RangeEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Range is an OSV affected range.
type Range struct {
	Type   string       `json:"type"`
	Events []RangeEvent `json:"events"`
}

// Affected reports whether version falls in any range or the explicit version list, following
// OSV semantics: events are applied in version order; introduced opens, fixed/limit close
// (exclusive), last_affected closes (inclusive). GIT ranges are not evaluated.
func Affected(version string, ranges []Range, versions []string) bool {
	if version == "" {
		return false
	}
	for _, v := range versions {
		if CompareVersions(v, version) == 0 {
			return true
		}
	}
	for _, r := range ranges {
		if strings.EqualFold(r.Type, "GIT") {
			continue
		}
		affected := false
		for _, e := range sortedEvents(r.Events) {
			switch {
			case e.Introduced != "":
				if e.Introduced == "0" || CompareVersions(version, e.Introduced) >= 0 {
					affected = true
				}
			case e.Fixed != "":
				if CompareVersions(version, e.Fixed) >= 0 {
					affected = false
				}
			case e.Limit != "":
				if CompareVersions(version, e.Limit) >= 0 {
					affected = false
				}
			case e.LastAffected != "":
				if CompareVersions(version, e.LastAffected) > 0 {
					affected = false
				}
			}
		}
		if affected {
			return true
		}
	}
	return false
}

func eventVersion(e RangeEvent) string {
	for _, v := range []string{e.Introduced, e.Fixed, e.LastAffected, e.Limit} {
		if v != "" {
			return v
		}
	}
	return ""
}

func sortedEvents(in []RangeEvent) []RangeEvent {
	out := append([]RangeEvent(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			a, b := eventVersion(out[j-1]), eventVersion(out[j])
			less := b == "0" && a != "0" || a != "0" && b != "0" && CompareVersions(b, a) < 0
			if !less {
				break
			}
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// FixedVersion returns the lowest fixed version above version in the ranges, if any.
func FixedVersion(version string, ranges []Range) string {
	best := ""
	for _, r := range ranges {
		for _, e := range r.Events {
			if e.Fixed != "" && CompareVersions(e.Fixed, version) > 0 && (best == "" || CompareVersions(e.Fixed, best) < 0) {
				best = e.Fixed
			}
		}
	}
	return best
}

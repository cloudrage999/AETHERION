package supplychain

import (
	"slices"
	"strings"
)

// LicenseVerdict is the outcome of checking one license expression against policy.
type LicenseVerdict string

// Verdicts.
const (
	LicenseAllowed LicenseVerdict = "allowed"
	LicenseDenied  LicenseVerdict = "denied"
	LicenseUnknown LicenseVerdict = "unknown"
)

// EvaluateLicense checks an SPDX license expression against allow and deny lists. "A OR B"
// is allowed when either side is; "A AND B" when both are; "WITH" exceptions are judged by the
// base license. A license on the deny list is denied. When an allow list is set, a license
// not on it is denied; with no allow list, a license not denied is allowed. An empty
// expression is unknown.
func EvaluateLicense(expr string, allow, deny []string) LicenseVerdict {
	toks := tokenize(expr)
	if len(toks) == 0 {
		return LicenseUnknown
	}
	p := &licParser{toks: toks, allow: norm(allow), deny: norm(deny)}
	v := p.or()
	if p.pos != len(p.toks) {
		return LicenseUnknown
	}
	return v
}

func norm(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, strings.ToLower(strings.TrimSpace(s)))
	}
	return out
}

func tokenize(s string) []string {
	s = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s)
	return strings.Fields(s)
}

type licParser struct {
	toks        []string
	pos         int
	allow, deny []string
}

func (p *licParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func rank(v LicenseVerdict) int {
	return map[LicenseVerdict]int{LicenseDenied: 0, LicenseUnknown: 1, LicenseAllowed: 2}[v]
}

func (p *licParser) or() LicenseVerdict {
	v := p.and()
	for strings.EqualFold(p.peek(), "OR") {
		p.pos++
		if w := p.and(); rank(w) > rank(v) {
			v = w
		}
	}
	return v
}

func (p *licParser) and() LicenseVerdict {
	v := p.atom()
	for strings.EqualFold(p.peek(), "AND") {
		p.pos++
		if w := p.atom(); rank(w) < rank(v) {
			v = w
		}
	}
	return v
}

func (p *licParser) atom() LicenseVerdict {
	t := p.peek()
	if t == "" {
		return LicenseUnknown
	}
	p.pos++
	if t == "(" {
		v := p.or()
		if p.peek() == ")" {
			p.pos++
		}
		return v
	}
	if strings.EqualFold(p.peek(), "WITH") {
		p.pos += 2
	}
	id := strings.ToLower(strings.TrimSuffix(t, "+"))
	switch {
	case id == "noassertion" || id == "none":
		return LicenseUnknown
	case slices.Contains(p.deny, id) || slices.Contains(p.deny, strings.ToLower(t)):
		return LicenseDenied
	case len(p.allow) == 0 || slices.Contains(p.allow, id) || slices.Contains(p.allow, strings.ToLower(t)):
		return LicenseAllowed
	}
	return LicenseDenied
}

// Package masking turns per-column masking rules into SQL expressions for copying data into
// lower environments (CAP-ENV-013). It is deny-by-default: every column needs an explicit rule,
// and columns that look like personal data cannot simply be kept without an explicit override.
package masking

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Rule names.
const (
	Keep     = "keep"      // copy unchanged
	KeepPII  = "keep!"     // copy unchanged although the column looks like personal data (explicit override)
	Null     = "null"      // replace with NULL (nullable columns only)
	Redact   = "redact"    // replace with a fixed marker
	Hash     = "hash"      // salted SHA-256, 16 hex chars: stable joins without the original value
	Email    = "email"     // user_<hash>@example.invalid
	Partial  = "partial"   // keep the last 4 characters, mask the rest
	FakeName = "fake_name" // "Person <hash>"
	Zero     = "zero"      // numeric columns: 0
)

// Rules lists every rule name.
var Rules = []string{Keep, KeepPII, Null, Redact, Hash, Email, Partial, FakeName, Zero}

// Column describes a source column.
type Column struct {
	Name     string
	DataType string // information_schema.columns.data_type
	Nullable bool
}

var (
	identRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	saltRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{0,64}$`)
	piiRe   = regexp.MustCompile(`(^|_)(e?mail|phone|mobile|msisdn|ssn|social|passport|tax_?id|national_?id|name|first_?name|last_?name|surname|full_?name|address|street|city|zip|postal|postcode|dob|birth|birthday|iban|account_?number|card|credit|cc_?number|cvv|password|passwd|secret|token|ip|ip_?address|lat|lon|latitude|longitude|geo)($|_)`)
)

// LooksPersonal reports whether a column name suggests personal or secret data.
func LooksPersonal(name string) bool { return piiRe.MatchString(name) }

// ParseRules parses "column:rule" entries.
func ParseRules(entries []string) (map[string]string, error) {
	out := map[string]string{}
	for _, e := range entries {
		col, rule, ok := strings.Cut(strings.TrimSpace(e), ":")
		col, rule = strings.TrimSpace(col), strings.TrimSpace(rule)
		if !ok || !identRe.MatchString(col) {
			return nil, fmt.Errorf("rule %q must look like column:rule with a lowercase column name", e)
		}
		if !slices.Contains(Rules, rule) {
			return nil, fmt.Errorf("column %s: unknown rule %q (one of %s)", col, rule, strings.Join(Rules, ", "))
		}
		if _, dup := out[col]; dup {
			return nil, fmt.Errorf("column %s has more than one rule", col)
		}
		out[col] = rule
	}
	return out, nil
}

func isText(t string) bool {
	return slices.Contains([]string{"text", "character varying", "character", "citext", "name"}, t)
}

func isNumeric(t string) bool {
	return slices.Contains([]string{"smallint", "integer", "bigint", "numeric", "real", "double precision", "decimal"}, t)
}

// Plan is the checked result of applying rules to a table's columns.
type Plan struct {
	Columns  []string          // target column order
	Exprs    []string          // SQL select expressions, aligned with Columns
	Rules    map[string]string // column -> rule
	Masked   []string          // columns whose values are transformed
	Kept     []string
	Warnings []string
}

// Build checks rules against the source columns and returns SELECT expressions. quote must quote
// an identifier safely. The salt is validated and inlined as a literal.
func Build(cols []Column, rules map[string]string, salt string, quote func(string) string) (*Plan, error) {
	if !saltRe.MatchString(salt) {
		return nil, fmt.Errorf("salt may contain only letters, digits, '-' and '_' (max 64)")
	}
	known := map[string]bool{}
	var problems []string
	p := &Plan{Rules: rules}
	lit := "'" + salt + "'"
	digest := func(c string) string {
		return fmt.Sprintf("encode(sha256(convert_to(%s || %s::text, 'UTF8')), 'hex')", lit, c)
	}
	for _, c := range cols {
		known[c.Name] = true
		rule, ok := rules[c.Name]
		if !ok {
			problems = append(problems, fmt.Sprintf("column %s has no masking rule (deny by default)", c.Name))
			continue
		}
		q := quote(c.Name)
		nullSafe := func(expr string) string { return fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL ELSE %s END", q, expr) }
		needText := func() bool {
			if !isText(c.DataType) {
				problems = append(problems, fmt.Sprintf("column %s (%s): rule %s needs a text column", c.Name, c.DataType, rule))
				return false
			}
			return true
		}
		var expr string
		switch rule {
		case Keep:
			if LooksPersonal(c.Name) {
				problems = append(problems, fmt.Sprintf("column %s looks like personal data; mask it, or use keep! to copy it unchanged on purpose", c.Name))
				continue
			}
			expr = q
		case KeepPII:
			expr = q
			p.Warnings = append(p.Warnings, fmt.Sprintf("column %s looks like personal data and is copied unchanged (keep!)", c.Name))
		case Null:
			if !c.Nullable {
				problems = append(problems, fmt.Sprintf("column %s is NOT NULL; rule null cannot apply", c.Name))
				continue
			}
			expr = "NULL"
		case Redact:
			if !needText() {
				continue
			}
			expr = nullSafe("'***'")
		case Hash:
			if !needText() {
				continue
			}
			expr = nullSafe("left(" + digest(q) + ", 16)")
		case Email:
			if !needText() {
				continue
			}
			expr = nullSafe("'user_' || left(" + digest(q) + ", 12) || '@example.invalid'")
		case Partial:
			if !needText() {
				continue
			}
			expr = nullSafe(fmt.Sprintf("repeat('*', greatest(length(%s) - 4, 0)) || right(%s, 4)", q, q))
		case FakeName:
			if !needText() {
				continue
			}
			expr = nullSafe("'Person ' || upper(left(" + digest(q) + ", 6))")
		case Zero:
			if !isNumeric(c.DataType) {
				problems = append(problems, fmt.Sprintf("column %s (%s): rule zero needs a numeric column", c.Name, c.DataType))
				continue
			}
			expr = nullSafe("0")
		}
		p.Columns = append(p.Columns, c.Name)
		p.Exprs = append(p.Exprs, expr)
		if rule == Keep || rule == KeepPII {
			p.Kept = append(p.Kept, c.Name)
		} else {
			p.Masked = append(p.Masked, c.Name)
		}
	}
	var unknown []string
	for c := range rules {
		if !known[c] {
			unknown = append(unknown, c)
		}
	}
	sort.Strings(unknown)
	for _, c := range unknown {
		problems = append(problems, fmt.Sprintf("rule for column %s, which the source table does not have", c))
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return p, nil
}

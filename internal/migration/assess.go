package migration

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

// ColumnCompat is the compatibility of one source column with its target column.
type ColumnCompat struct {
	Column     string `json:"column"`
	SourceType string `json:"source_type,omitempty"`
	TargetType string `json:"target_type,omitempty"`
	Compat     string `json:"compat"` // same | widening | narrowing | incompatible | source_only | target_only
	Note       string `json:"note,omitempty"`
}

// TableAssessment is the migration readiness of one source table.
type TableAssessment struct {
	Table        string         `json:"table"`
	Rows         int64          `json:"rows"`
	SizeBytes    int64          `json:"size_bytes"`
	Key          string         `json:"key,omitempty"`
	Chunked      bool           `json:"chunked"`
	TargetExists bool           `json:"target_exists"`
	TargetRows   int64          `json:"target_rows"`
	Columns      []ColumnCompat `json:"columns"`
	DependsOn    []string       `json:"depends_on"`
	Blockers     []string       `json:"blockers"`
	Warnings     []string       `json:"warnings"`
}

// TableDiff is the structural difference of a table present on both sides (CAP-DAT-007).
type TableDiff struct {
	Table          string   `json:"table"`
	Columns        []string `json:"columns"`
	IndexesOnlyIn  []string `json:"indexes_only_in_source"`
	IndexesMissing []string `json:"indexes_only_in_target"`
	ChecksOnlyIn   []string `json:"checks_only_in_source"`
	ChecksMissing  []string `json:"checks_only_in_target"`
	ForeignKeys    []string `json:"foreign_key_differences"`
	PrimaryKey     string   `json:"primary_key_difference,omitempty"`
}

// SchemaDiff compares source and target schemas.
type SchemaDiff struct {
	OnlyInSource []string    `json:"only_in_source"`
	OnlyInTarget []string    `json:"only_in_target"`
	Tables       []TableDiff `json:"tables"`
	Identical    bool        `json:"identical"`
}

// Assessment is the compatibility assessment of a migration (CAP-MIG-001).
type Assessment struct {
	Source    provider.SchemaSnapshot `json:"source"`
	Target    provider.SchemaSnapshot `json:"target"`
	Tables    []TableAssessment       `json:"tables"`
	Compare   SchemaDiff              `json:"compare"`
	Levels    [][]string              `json:"dependency_levels"` // migrate level 0 first
	Blockers  []string                `json:"blockers"`
	Warnings  []string                `json:"warnings"`
	TotalRows int64                   `json:"total_rows"`
	TotalSize int64                   `json:"total_size_bytes"`
	Upgrade   *Upgrade                `json:"upgrade,omitempty"` // server version comparison (CAP-MIG-021)
}

var typmodRe = regexp.MustCompile(`^([a-z ]+)\((\d+)(?:,(\d+))?\)$`)

func parseType(t string) (base string, p, s int) {
	if m := typmodRe.FindStringSubmatch(t); m != nil {
		p, _ = strconv.Atoi(m[2])
		if m[3] != "" {
			s, _ = strconv.Atoi(m[3])
		}
		return strings.TrimSpace(m[1]), p, s
	}
	return t, -1, -1
}

var rank = map[string]int{"smallint": 1, "integer": 2, "bigint": 3, "numeric": 4}

// Compat classifies moving values of type from into type to.
func Compat(from, to string) (string, string) {
	if from == to {
		return "same", ""
	}
	fb, fp, fs := parseType(from)
	tb, tp, ts := parseType(to)
	textish := func(b string) bool { return b == "text" || b == "character varying" || b == "character" }
	switch {
	case rank[fb] > 0 && rank[tb] > 0:
		if fb == "numeric" && tb == "numeric" {
			if tp < 0 || (fp >= 0 && tp-ts >= fp-fs && ts >= fs) {
				return "widening", ""
			}
			return "narrowing", "precision or scale shrinks; values may be rejected or rounded"
		}
		if tb == "numeric" && tp >= 0 && tp-ts < 19 {
			return "narrowing", "numeric precision may not hold every integer value"
		}
		if rank[tb] >= rank[fb] {
			return "widening", ""
		}
		return "narrowing", "values outside the target range will be rejected"
	case fb == "real" && tb == "double precision":
		return "widening", ""
	case fb == "double precision" && tb == "real":
		return "narrowing", "precision is lost"
	case textish(fb) && textish(tb):
		if tb == "text" || (fb != "text" && tp >= fp && fp >= 0) || tp < 0 {
			return "widening", ""
		}
		return "narrowing", "longer values will be rejected"
	case textish(tb):
		return "widening", "values are converted to their text form"
	case fb == "timestamp without time zone" && tb == "timestamp with time zone":
		return "narrowing", "values are interpreted as UTC"
	case fb == "date" && strings.HasPrefix(tb, "timestamp"):
		return "widening", ""
	case fb == "json" && tb == "jsonb":
		return "widening", "duplicate keys and key order are not preserved"
	}
	return "incompatible", "needs an explicit cast transform"
}

func intKey(t provider.TableShape) string {
	if len(t.PrimaryKey) != 1 {
		return ""
	}
	c, _ := t.Column(t.PrimaryKey[0])
	if slices.Contains(intTypes, c.Type) {
		return c.Name
	}
	return ""
}

func normIndex(def string) string {
	// "CREATE UNIQUE INDEX name ON table USING btree (a)" -> "UNIQUE ON table USING btree (a)"
	def = strings.TrimPrefix(def, "CREATE ")
	unique := strings.HasPrefix(def, "UNIQUE ")
	def = strings.TrimPrefix(def, "UNIQUE ")
	def = strings.TrimPrefix(def, "INDEX ")
	if _, rest, ok := strings.Cut(def, " ON "); ok {
		def = "ON " + rest
	}
	if unique {
		def = "UNIQUE " + def
	}
	return def
}

func diffStrings(a, b []string) (onlyA, onlyB []string) {
	onlyA, onlyB = []string{}, []string{}
	for _, x := range a {
		if !slices.Contains(b, x) {
			onlyA = append(onlyA, x)
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			onlyB = append(onlyB, x)
		}
	}
	return
}

// assess computes compatibility, schema differences and dependency levels.
func assess(src, dst provider.SchemaSnapshot) *Assessment {
	a := &Assessment{Source: src, Target: dst, Tables: []TableAssessment{}, Blockers: []string{}, Warnings: []string{},
		Compare: SchemaDiff{OnlyInSource: []string{}, OnlyInTarget: []string{}, Tables: []TableDiff{}}, Levels: [][]string{}}
	if !src.Exists {
		a.Blockers = append(a.Blockers, "source schema "+src.Schema+" does not exist")
	}
	if !dst.Exists {
		a.Blockers = append(a.Blockers, "target schema "+dst.Schema+" does not exist; provision it from the source (POST .../provision-target) or create it and its tables first")
	}
	for side, sn := range map[string]provider.SchemaSnapshot{"source": src, "target": dst} {
		switch {
		case sn.Transport == nil:
			a.Warnings = append(a.Warnings, side+" connection: encryption in transit could not be determined")
		case !sn.Transport.Encrypted:
			a.Warnings = append(a.Warnings, side+" connection is not encrypted in transit; set sslmode=verify-full on the connection")
		}
	}
	sort.Strings(a.Warnings)
	a.Upgrade = assessUpgrade(src, dst)
	a.Blockers = append(a.Blockers, a.Upgrade.Blockers...)
	a.Warnings = append(a.Warnings, a.Upgrade.Warnings...)
	for _, u := range src.Unsupported {
		a.Warnings = append(a.Warnings, "source "+u+" is not migrated")
	}
	for _, ext := range src.Extensions {
		if !slices.Contains(dst.Extensions, ext) {
			a.Warnings = append(a.Warnings, "extension "+ext+" is installed on the source but not on the target")
		}
	}
	for _, t := range dst.Tables {
		if _, ok := src.Table(t.Name); !ok {
			a.Compare.OnlyInTarget = append(a.Compare.OnlyInTarget, t.Name)
		}
	}
	for _, st := range src.Tables {
		ta := TableAssessment{Table: st.Name, Rows: st.Rows, SizeBytes: st.SizeBytes, Columns: []ColumnCompat{}, DependsOn: []string{}, Blockers: []string{}, Warnings: []string{}}
		a.TotalRows += st.Rows
		a.TotalSize += st.SizeBytes
		for _, fk := range st.ForeignKeys {
			ref := strings.TrimPrefix(fk.RefTable, src.Schema+".")
			if ref != st.Name && !slices.Contains(ta.DependsOn, ref) {
				ta.DependsOn = append(ta.DependsOn, ref)
			}
		}
		ta.Key = intKey(st)
		ta.Chunked = ta.Key != ""
		if !ta.Chunked {
			ta.Warnings = append(ta.Warnings, "no single-column integer primary key: copied as one unchunked range, ordered by row text")
		}
		if st.Triggers > 0 {
			ta.Warnings = append(ta.Warnings, "source has triggers; their logic is not migrated")
		}
		tt, ok := dst.Table(st.Name)
		if !ok {
			a.Compare.OnlyInSource = append(a.Compare.OnlyInSource, st.Name)
			ta.Warnings = append(ta.Warnings, "no target table with the same name; map it to another table or leave it out")
			a.Tables = append(a.Tables, ta)
			continue
		}
		ta.TargetExists, ta.TargetRows = true, tt.Rows
		if tt.Rows > 0 {
			ta.Warnings = append(ta.Warnings, strconv.FormatInt(tt.Rows, 10)+" rows already in the target; migrated ranges replace them and rollback cannot restore them")
		}
		if tt.Triggers > 0 {
			ta.Warnings = append(ta.Warnings, "target has triggers that will fire for every migrated row")
		}
		td := TableDiff{Table: st.Name, Columns: []string{}, ForeignKeys: []string{}}
		for _, sc := range st.Columns {
			tc, ok := tt.Column(sc.Name)
			if !ok {
				ta.Columns = append(ta.Columns, ColumnCompat{Column: sc.Name, SourceType: sc.Type, Compat: "source_only", Note: "not in the target; data is dropped unless mapped"})
				td.Columns = append(td.Columns, sc.Name+": only in source")
				continue
			}
			c, note := Compat(sc.Type, tc.Type)
			if tc.Generated {
				c, note = "incompatible", "target column is generated and cannot be written"
			}
			if sc.Nullable && !tc.Nullable && c != "incompatible" {
				note = strings.TrimSpace(note + " target is NOT NULL; NULL rows will be rejected")
			}
			ta.Columns = append(ta.Columns, ColumnCompat{Column: sc.Name, SourceType: sc.Type, TargetType: tc.Type, Compat: c, Note: note})
			if c != "same" || sc.Nullable != tc.Nullable {
				td.Columns = append(td.Columns, sc.Name+": "+sc.Type+nullTxt(sc.Nullable)+" -> "+tc.Type+nullTxt(tc.Nullable))
			}
		}
		for _, tc := range tt.Columns {
			if _, ok := st.Column(tc.Name); !ok {
				note := "only in target"
				if !tc.Nullable && tc.Default == "" && tc.Identity == "" && !tc.Generated {
					note = "NOT NULL without default: must be mapped (for example with a constant)"
					ta.Blockers = append(ta.Blockers, "target column "+tc.Name+" is NOT NULL without a default and has no source column")
				}
				ta.Columns = append(ta.Columns, ColumnCompat{Column: tc.Name, TargetType: tc.Type, Compat: "target_only", Note: note})
				td.Columns = append(td.Columns, tc.Name+": only in target")
			}
		}
		si, ti := make([]string, len(st.Indexes)), make([]string, len(tt.Indexes))
		for i, x := range st.Indexes {
			si[i] = normIndex(x)
		}
		for i, x := range tt.Indexes {
			ti[i] = normIndex(x)
		}
		td.IndexesOnlyIn, td.IndexesMissing = diffStrings(si, ti)
		td.ChecksOnlyIn, td.ChecksMissing = diffStrings(st.Checks, tt.Checks)
		if len(td.ChecksMissing) > 0 {
			ta.Warnings = append(ta.Warnings, "target has checks the source does not enforce; violating rows will be rejected")
		}
		fkKey := func(t provider.TableShape, schema string) []string {
			out := []string{}
			for _, f := range t.ForeignKeys {
				out = append(out, strings.Join(f.Columns, ",")+" -> "+strings.TrimPrefix(f.RefTable, schema+"."))
			}
			return out
		}
		fa, fb := diffStrings(fkKey(st, src.Schema), fkKey(tt, dst.Schema))
		for _, f := range fa {
			td.ForeignKeys = append(td.ForeignKeys, "only in source: "+f)
		}
		for _, f := range fb {
			td.ForeignKeys = append(td.ForeignKeys, "only in target: "+f)
		}
		if strings.Join(st.PrimaryKey, ",") != strings.Join(tt.PrimaryKey, ",") {
			td.PrimaryKey = "(" + strings.Join(st.PrimaryKey, ",") + ") -> (" + strings.Join(tt.PrimaryKey, ",") + ")"
			if ta.Key != "" && intKey(tt) == "" {
				ta.Warnings = append(ta.Warnings, "target has no matching integer primary key; ranges are deleted and rewritten by the mapped key column")
			}
		}
		if len(td.Columns)+len(td.IndexesOnlyIn)+len(td.IndexesMissing)+len(td.ChecksOnlyIn)+len(td.ChecksMissing)+len(td.ForeignKeys) > 0 || td.PrimaryKey != "" {
			a.Compare.Tables = append(a.Compare.Tables, td)
		}
		for _, b := range ta.Blockers {
			a.Blockers = append(a.Blockers, st.Name+": "+b)
		}
		a.Tables = append(a.Tables, ta)
	}
	a.Compare.Identical = len(a.Compare.OnlyInSource) == 0 && len(a.Compare.OnlyInTarget) == 0 && len(a.Compare.Tables) == 0
	a.Levels = levels(a.Tables)
	return a
}

func nullTxt(n bool) string {
	if n {
		return ""
	}
	return " not null"
}

// levels orders tables so referenced tables come first; cycles end up in the last level.
func levels(ts []TableAssessment) [][]string {
	left := map[string][]string{}
	for _, t := range ts {
		left[t.Table] = t.DependsOn
	}
	out := [][]string{}
	done := map[string]bool{}
	for len(left) > 0 {
		var lvl []string
		for t, deps := range left {
			ready := true
			for _, d := range deps {
				if _, pending := left[d]; pending && !done[d] {
					ready = false
				}
			}
			if ready {
				lvl = append(lvl, t)
			}
		}
		if len(lvl) == 0 { // cycle
			for t := range left {
				lvl = append(lvl, t)
			}
		}
		sort.Strings(lvl)
		for _, t := range lvl {
			done[t] = true
			delete(left, t)
		}
		out = append(out, lvl)
	}
	return out
}

// defaultMapping maps same-named tables and columns with identity transforms.
func defaultMapping(a *Assessment) MappingSpec {
	spec := MappingSpec{Tables: []TableMap{}}
	for _, t := range a.Tables {
		if !t.TargetExists {
			continue
		}
		tm := TableMap{Source: t.Table, Target: t.Table, Key: t.Key, Columns: []provider.ColumnMap{}}
		st, _ := a.Source.Table(t.Table)
		tt, _ := a.Target.Table(t.Table)
		for _, c := range st.Columns {
			if tc, ok := tt.Column(c.Name); ok && !tc.Generated {
				tm.Columns = append(tm.Columns, provider.ColumnMap{Source: c.Name, Target: c.Name})
			}
		}
		if tm.Key != "" {
			if _, ok := tt.Column(tm.Key); !ok {
				tm.Key = ""
			}
		}
		spec.Tables = append(spec.Tables, tm)
	}
	return spec
}

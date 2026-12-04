package migration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/provider"
)

// TableMap maps one source table to one target table.
type TableMap struct {
	Source  string               `json:"source"`
	Target  string               `json:"target"`
	Key     string               `json:"key,omitempty"` // source integer key; empty copies unchunked
	Columns []provider.ColumnMap `json:"columns"`
}

// TargetKey is the target column the key is mapped to.
func (t TableMap) TargetKey() string {
	for _, c := range t.Columns {
		if t.Key != "" && c.Source == t.Key {
			return c.Target
		}
	}
	return ""
}

// MappingSpec is a versioned source-to-target mapping (CAP-MIG-002).
type MappingSpec struct {
	Tables []TableMap `json:"tables"`
}

// Table returns the mapping of a source table.
func (m MappingSpec) Table(source string) (TableMap, bool) {
	for _, t := range m.Tables {
		if t.Source == source {
			return t, true
		}
	}
	return TableMap{}, false
}

// Mapping is one stored version.
type Mapping struct {
	Version    int         `json:"version"`
	Spec       MappingSpec `json:"spec"`
	Digest     string      `json:"digest"`
	Warnings   []string    `json:"warnings"`
	CreatedBy  string      `json:"created_by"`
	CreatedAt  time.Time   `json:"created_at"`
	ApprovedBy *string     `json:"approved_by,omitempty"`
	ApprovedAt *time.Time  `json:"approved_at,omitempty"`
}

// validateMapping checks a mapping against the assessment; it returns blocking problems and
// warnings.
func validateMapping(a *Assessment, spec MappingSpec) (problems, warnings []string) {
	problems, warnings = []string{}, []string{}
	if len(spec.Tables) == 0 {
		return []string{"mapping has no tables"}, warnings
	}
	seenSrc, seenDst := map[string]bool{}, map[string]bool{}
	for _, t := range spec.Tables {
		st, ok := a.Source.Table(t.Source)
		if !ok {
			problems = append(problems, "source table "+t.Source+" does not exist")
			continue
		}
		tt, ok := a.Target.Table(t.Target)
		if !ok {
			problems = append(problems, t.Source+": target table "+t.Target+" does not exist")
			continue
		}
		if seenSrc[t.Source] || seenDst[t.Target] {
			problems = append(problems, t.Source+": each source and target table may be mapped once")
		}
		seenSrc[t.Source], seenDst[t.Target] = true, true
		if len(t.Columns) == 0 {
			problems = append(problems, t.Source+": no columns mapped")
		}
		mappedTargets := map[string]bool{}
		for _, c := range t.Columns {
			name, arg, err := provider.ParseTransform(c.Transform)
			if err != nil {
				problems = append(problems, t.Source+"."+c.Target+": "+err.Error())
				continue
			}
			tc, ok := tt.Column(c.Target)
			if !ok {
				problems = append(problems, t.Source+": target column "+c.Target+" does not exist")
				continue
			}
			if tc.Generated || tc.Identity == "always" {
				problems = append(problems, t.Source+": target column "+c.Target+" is generated or GENERATED ALWAYS and cannot be written")
			}
			if mappedTargets[c.Target] {
				problems = append(problems, t.Source+": target column "+c.Target+" is mapped twice")
			}
			mappedTargets[c.Target] = true
			if name == "constant" {
				if c.Source != "" {
					problems = append(problems, t.Source+"."+c.Target+": a constant takes no source column")
				}
				continue
			}
			sc, ok := st.Column(c.Source)
			if !ok {
				problems = append(problems, t.Source+": source column "+c.Source+" does not exist")
				continue
			}
			from := sc.Type
			switch name {
			case "lower", "upper", "trim", "null_if_empty", "hash", "coalesce":
				from = "text"
			case "cast":
				from = arg
			}
			compat, note := Compat(from, tc.Type)
			switch compat {
			case "incompatible":
				problems = append(problems, t.Source+"."+c.Source+" ("+from+") -> "+c.Target+" ("+tc.Type+"): "+note)
			case "narrowing":
				warnings = append(warnings, t.Source+"."+c.Source+" -> "+c.Target+": "+note)
			}
		}
		for _, tc := range tt.Columns {
			if !mappedTargets[tc.Name] && !tc.Nullable && tc.Default == "" && tc.Identity == "" && !tc.Generated {
				problems = append(problems, t.Source+": target column "+tc.Name+" is NOT NULL without a default and is not mapped")
			}
		}
		if t.Key != "" {
			sc, ok := st.Column(t.Key)
			switch {
			case !ok:
				problems = append(problems, t.Source+": key column "+t.Key+" does not exist")
			case !slices.Contains(intTypes, sc.Type):
				problems = append(problems, t.Source+": key column "+t.Key+" must be smallint, integer or bigint for deterministic ranges")
			case t.TargetKey() == "":
				problems = append(problems, t.Source+": the key column must be mapped to a target column")
			default:
				for _, c := range t.Columns {
					if c.Source == t.Key {
						if n, arg, _ := provider.ParseTransform(c.Transform); n != "identity" && !(n == "cast" && slices.Contains(intTypes, arg)) {
							problems = append(problems, t.Source+": the key may only be copied as is or cast to an integer type")
						}
					}
				}
				if len(st.PrimaryKey) != 1 || st.PrimaryKey[0] != t.Key {
					warnings = append(warnings, t.Source+": key "+t.Key+" is not the primary key; ranges must still be unique to be deterministic")
				}
			}
		} else {
			warnings = append(warnings, t.Source+": no key; copied as one unchunked range")
		}
	}
	return problems, warnings
}

func digest(spec MappingSpec) string {
	b, _ := json.Marshal(spec)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s *Service) storeMapping(ctx context.Context, tx pgx.Tx, tenantID, migID, actor string, spec MappingSpec, warnings []string) (*Mapping, error) {
	var v int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(version),0)+1 FROM migration_mappings WHERE migration_id=$1`, migID).Scan(&v); err != nil {
		return nil, err
	}
	d := digest(spec)
	var prev string
	if err := tx.QueryRow(ctx, `SELECT digest FROM migration_mappings WHERE migration_id=$1 ORDER BY version DESC LIMIT 1`, migID).Scan(&prev); err == nil && prev == d {
		return s.mapping(ctx, tx, migID, v-1) // unchanged: keep the current version (and its approval)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO migration_mappings(id,tenant_id,migration_id,version,spec,digest,warnings,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		ids.New(), tenantID, migID, v, spec, d, warnings, actor); err != nil {
		return nil, err
	}
	return s.mapping(ctx, tx, migID, v)
}

// PutMapping validates and stores a new mapping version; approval starts over.
func (s *Service) PutMapping(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID string, spec MappingSpec) (*Mapping, error) {
	m, err := s.Get(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	if m.Assessment == nil {
		return nil, conflict("assess the migration before mapping it")
	}
	if slices.Contains([]string{"cut_over", "decommission_pending", "decommissioned"}, m.Status) {
		return nil, conflict("migration is %s; the mapping is frozen", m.Status)
	}
	problems, warnings := validateMapping(m.Assessment, spec)
	if len(problems) > 0 {
		return nil, &Error{Code: 400, Msg: "mapping has problems", Details: map[string]any{"problems": problems, "warnings": warnings}}
	}
	mp, err := s.storeMapping(ctx, tx, tenantID, migID, actor, spec, warnings)
	if err != nil {
		return nil, err
	}
	return mp, s.audit(ctx, tx, tenantID, cellID, actor, "migration.mapping_saved", migID, map[string]any{"version": mp.Version, "digest": mp.Digest, "warnings": warnings})
}

// ApproveMapping records the review of a mapping version by someone other than its author
// (CAP-DAT-007: migration review).
func (s *Service) ApproveMapping(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, migID string, version int) (*Mapping, error) {
	mp, err := s.mapping(ctx, tx, migID, version)
	if err != nil {
		return nil, err
	}
	if mp.ApprovedBy != nil {
		return mp, nil
	}
	if mp.CreatedBy == actor {
		return nil, forbidden("a mapping must be reviewed by someone other than its author")
	}
	var latest int
	if err := tx.QueryRow(ctx, `SELECT max(version) FROM migration_mappings WHERE migration_id=$1`, migID).Scan(&latest); err != nil {
		return nil, err
	}
	if version != latest {
		return nil, conflict("only the latest mapping version (%d) can be approved", latest)
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_mappings SET approved_by=$3, approved_at=now() WHERE migration_id=$1 AND version=$2`, migID, version, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.mapping_approved", migID, map[string]any{"version": version, "digest": mp.Digest}); err != nil {
		return nil, err
	}
	return s.mapping(ctx, tx, migID, version)
}

func scanMapping(r pgx.Row) (*Mapping, error) {
	mp := &Mapping{}
	err := r.Scan(&mp.Version, &mp.Spec, &mp.Digest, &mp.Warnings, &mp.CreatedBy, &mp.CreatedAt, &mp.ApprovedBy, &mp.ApprovedAt)
	return mp, err
}

const mappingCols = `version,spec,digest,warnings,created_by,created_at,approved_by,approved_at`

func (s *Service) mapping(ctx context.Context, tx pgx.Tx, migID string, version int) (*Mapping, error) {
	mp, err := scanMapping(tx.QueryRow(ctx, `SELECT `+mappingCols+` FROM migration_mappings WHERE migration_id=$1 AND version=$2`, migID, version))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{Code: 404, Msg: "mapping version not found"}
	}
	return mp, err
}

// Latest returns the newest mapping version, or nil.
func (s *Service) Latest(ctx context.Context, tx pgx.Tx, migID string) (*Mapping, error) {
	mp, err := scanMapping(tx.QueryRow(ctx, `SELECT `+mappingCols+` FROM migration_mappings WHERE migration_id=$1 ORDER BY version DESC LIMIT 1`, migID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return mp, err
}

// Mappings lists every version, newest first.
func (s *Service) Mappings(ctx context.Context, tx pgx.Tx, migID string) ([]Mapping, error) {
	rows, err := tx.Query(ctx, `SELECT `+mappingCols+` FROM migration_mappings WHERE migration_id=$1 ORDER BY version DESC`, migID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Mapping, error) { m, err := scanMapping(r); return *m, err })
}

package worker

import (
	"context"
	"encoding/json"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
)

// runMigration executes migration jobs. Source and target credentials are brokered
// separately and only for the job's own connections.
func (w *Worker) runMigration(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.MigrationInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	sp, src, err := w.connectionAs(ctx, job, in.Connection, "")
	if err != nil {
		return nil, err
	}
	var dst provider.Connection
	var tp provider.Provider
	if job.Kind != jobs.KindMigRanges {
		if tp, dst, err = w.connectionAs(ctx, job, in.Target, "target"); err != nil {
			return nil, err
		}
		if tp.Describe().Name != sp.Describe().Name {
			return w.runForeignMigration(ctx, job, &in, sp, tp, src, dst)
		}
	}
	m, ok := sp.(provider.Migrator)
	if !ok {
		if rs, ok := sp.(provider.RowSource); ok && job.Kind == jobs.KindMigRanges {
			return rs.Ranges(ctx, src, in.SourceSchema, in.Ranges)
		}
		return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" does not support migrations", nil), provider.CodeInvalid)
	}
	switch job.Kind {
	case jobs.KindMigAssess:
		s, err := m.Snapshot(ctx, src, in.SourceSchema)
		if err != nil {
			return nil, err
		}
		t, err := m.Snapshot(ctx, dst, in.TargetSchema)
		if err != nil {
			return nil, err
		}
		return jobs.AssessResult{Source: *s, Target: *t}, nil
	case jobs.KindMigRanges:
		return m.Ranges(ctx, src, in.SourceSchema, in.Ranges)
	case jobs.KindMigChunk:
		if in.Chunk == nil {
			return nil, provider.Permanent("chunk job without a chunk", nil)
		}
		return m.CopyChunk(ctx, src, dst, *in.Chunk)
	case jobs.KindMigValidate:
		return m.Validate(ctx, src, dst, in.Validate)
	case jobs.KindMigProvision:
		pv, ok := sp.(provider.SchemaProvisioner)
		if !ok {
			return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot provision schemas", nil), provider.CodeInvalid)
		}
		s, err := m.Snapshot(ctx, src, in.SourceSchema)
		if err != nil {
			return nil, err
		}
		if !s.Exists {
			return nil, provider.Permanent("source schema "+in.SourceSchema+" does not exist", nil)
		}
		return pv.ProvisionSchema(ctx, dst, in.TargetSchema, *s, in.Tables)
	case jobs.KindMigClear:
		out := map[string]int64{}
		for _, t := range in.Clear {
			n, err := m.ClearRange(ctx, dst, in.TargetSchema, t.Table, t.Key, nil, nil)
			if err != nil {
				return nil, err
			}
			out[t.Table] = n
		}
		return out, nil
	}
	return nil, provider.Permanent("unknown migration job "+job.Kind, nil)
}

// runForeignMigration runs a migration between engines (CAP-MIG-020): the source provider
// reads rows, the target provider stages, maps, writes and validates them.
func (w *Worker) runForeignMigration(ctx context.Context, job *jobs.Job, in *jobs.MigrationInput, sp, tp provider.Provider, src, dst provider.Connection) (any, error) {
	rs, ok := sp.(provider.RowSource)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Connection.Provider+" cannot be the source of a migration into another engine", nil), provider.CodeInvalid)
	}
	sink, ok := tp.(provider.RowSink)
	tm, ok2 := tp.(provider.Migrator)
	if !ok || !ok2 {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Target.Provider+" cannot receive rows from another engine", nil), provider.CodeInvalid)
	}
	switch job.Kind {
	case jobs.KindMigAssess:
		s, err := rs.Snapshot(ctx, src, in.SourceSchema)
		if err != nil {
			return nil, err
		}
		t, err := tm.Snapshot(ctx, dst, in.TargetSchema)
		if err != nil {
			return nil, err
		}
		return jobs.AssessResult{Source: *s, Target: *t}, nil
	case jobs.KindMigChunk:
		if in.Chunk == nil {
			return nil, provider.Permanent("chunk job without a chunk", nil)
		}
		c := *in.Chunk
		rows, err := rs.ReadRows(ctx, src, provider.RowRead{Schema: c.SourceSchema, Table: c.SourceTable, Columns: sourceColumns(c.Columns, c.Key), Key: c.Key, Lo: c.Lo, Hi: c.Hi, Limit: c.Limit})
		if err != nil {
			return nil, err
		}
		return sink.CopyChunkFrom(ctx, dst, c, rows)
	case jobs.KindMigValidate:
		out := []provider.TableValidation{}
		for _, t := range in.Validate {
			rows, err := rs.ReadRows(ctx, src, provider.RowRead{Schema: t.SourceSchema, Table: t.SourceTable, Columns: sourceColumns(t.Columns, t.Key), Key: t.Key})
			if err != nil {
				return nil, err
			}
			v, err := sink.ValidateFrom(ctx, dst, t, rows)
			if err != nil {
				return nil, err
			}
			out = append(out, *v)
		}
		return out, nil
	case jobs.KindMigProvision:
		pv, ok := tp.(provider.SchemaProvisioner)
		if !ok {
			return nil, provider.WithCode(provider.Permanent("provider "+in.Target.Provider+" cannot provision schemas", nil), provider.CodeInvalid)
		}
		s, err := rs.Snapshot(ctx, src, in.SourceSchema)
		if err != nil {
			return nil, err
		}
		if !s.Exists {
			return nil, provider.Permanent("source schema "+in.SourceSchema+" does not exist", nil)
		}
		return pv.ProvisionSchema(ctx, dst, in.TargetSchema, *s, in.Tables)
	case jobs.KindMigClear:
		out := map[string]int64{}
		for _, t := range in.Clear {
			n, err := tm.ClearRange(ctx, dst, in.TargetSchema, t.Table, t.Key, nil, nil)
			if err != nil {
				return nil, err
			}
			out[t.Table] = n
		}
		return out, nil
	}
	return nil, provider.Permanent("unknown migration job "+job.Kind, nil)
}

// sourceColumns lists the source columns a mapping reads, plus the key.
func sourceColumns(cols []provider.ColumnMap, key string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	add(key)
	for _, c := range cols {
		add(c.Source)
	}
	return out
}

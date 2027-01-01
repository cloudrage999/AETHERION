package postgres

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Failover operations (CAP-BDR-014): fence a primary by making it read-only, and promote a
// streaming standby. Promotion refuses to lose data silently: the caller gives the fenced
// primary's final WAL position and the standby must have replayed it, or the caller accepts
// data loss explicitly.

func replicationOps() []provider.OperationSpec {
	return []provider.OperationSpec{
		{Name: "postgres.set_read_only", Title: "Fence or unfence a server (read-only)", Support: provider.Supported, BaseRisk: "high", Idempotent: true, PlanExact: true,
			Description: "ALTER SYSTEM SET default_transaction_read_only and reload, optionally ending other client sessions so no write transaction stays open. Verified with a write probe on a new session; the verification reports the server's final WAL position (wal_lsn).",
			Rollback:    "postgres.set_read_only with the opposite value",
			Undo:        []provider.Undo{{Operation: "postgres.set_read_only", Params: map[string]any{"read_only": "$param:read_only"}, Values: map[string]map[string]any{"read_only": {"true": false, "false": true}}}},
			Params: []provider.ParamSpec{{Name: "read_only", Type: "bool", Required: true},
				{Name: "terminate_sessions", Type: "bool", Default: true, Description: "end other client sessions when fencing"}},
			Limitations: []string{"needs a superuser (ALTER SYSTEM)", "a session can still SET default_transaction_read_only = off itself; end sessions to close that window"}},
		{Name: "postgres.promote", Title: "Promote a standby", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
			Description: "pg_promote() on a streaming standby after checking it has replayed expect_lsn (the fenced primary's final position, waiting up to wait_s). Verified by pg_is_in_recovery() = false and a write probe.",
			Rollback:    "none: a promoted server starts a new timeline; the former primary must be re-seeded as a standby of it",
			Params: []provider.ParamSpec{{Name: "expect_lsn", Type: "string", Description: "WAL position the standby must have replayed, e.g. the fence step's wal_lsn"},
				{Name: "wait_s", Type: "int", Default: 30}, {Name: "allow_data_loss", Type: "bool", Default: false, Description: "promote even if expect_lsn is unknown or not yet replayed"}}},
	}
}

func isReplicationOp(op string) bool {
	return op == "postgres.set_read_only" || op == "postgres.promote"
}

// parseLSN turns "16/B374D848" into a byte position.
func parseLSN(s string) (uint64, error) {
	hi, lo, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok {
		return 0, fmt.Errorf("invalid LSN %q", s)
	}
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("invalid LSN %q", s)
	}
	return h<<32 | l, nil
}

type replState struct {
	inRecovery   bool
	readOnly     bool
	walLSN       string // primary: pg_current_wal_flush_lsn()
	receiveLSN   string // standby
	replayLSN    string // standby
	replayDelayS *float64
	receiver     string
	sessions     int
}

func readReplState(ctx context.Context, conn *pgx.Conn) (*replState, error) {
	st := &replState{}
	var ro string
	if err := conn.QueryRow(ctx, `SELECT pg_is_in_recovery(), current_setting('default_transaction_read_only')`).Scan(&st.inRecovery, &ro); err != nil {
		return nil, classify("read recovery state", err)
	}
	st.readOnly = ro == "on"
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()`).Scan(&st.sessions); err != nil {
		return nil, classify("count sessions", err)
	}
	if !st.inRecovery {
		if err := conn.QueryRow(ctx, `SELECT pg_current_wal_flush_lsn()::text`).Scan(&st.walLSN); err != nil {
			return nil, classify("read WAL position", err)
		}
		return st, nil
	}
	var recv, replay *string
	if err := conn.QueryRow(ctx, `SELECT pg_last_wal_receive_lsn()::text, pg_last_wal_replay_lsn()::text,
		EXTRACT(EPOCH FROM now()-pg_last_xact_replay_timestamp())::float8`).Scan(&recv, &replay, &st.replayDelayS); err != nil {
		return nil, classify("read replay position", err)
	}
	if recv != nil {
		st.receiveLSN = *recv
	}
	if replay != nil {
		st.replayLSN = *replay
	}
	_ = conn.QueryRow(ctx, `SELECT status FROM pg_stat_wal_receiver`).Scan(&st.receiver)
	return st, nil
}

// writeProbe reports whether a new transaction on conn can write (a temporary table, rolled back).
func writeProbe(ctx context.Context, conn *pgx.Conn) (bool, string) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return false, err.Error()
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE aeth_write_probe(i int)`); err != nil {
		return false, err.Error()
	}
	return true, "a write transaction succeeded (rolled back)"
}

func (p *Provider) planReplication(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	conn, pc, err := p.connect(ctx, c, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	ref := serverRef(pc)
	st, err := readReplState(ctx, conn)
	if err != nil {
		return nil, err
	}
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"in_recovery": st.inRecovery, "read_only": st.readOnly, "client_sessions": st.sessions}}
	switch r.Operation {
	case "postgres.set_read_only":
		ro := provider.BoolParam(r.Params, "read_only", true)
		if _, ok := r.Params["read_only"]; !ok {
			return nil, provider.Business("read_only is required")
		}
		if st.inRecovery {
			return nil, provider.Business("the server is a standby; it is read-only until promoted")
		}
		pl.Facts["wal_lsn"] = st.walLSN
		if st.readOnly == ro {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.server", ProviderRef: ref, Detail: fmt.Sprintf("default_transaction_read_only is already %v", ro)}}
			return pl, nil
		}
		v := map[bool]string{true: "on", false: "off"}[ro]
		pl.Statements = []string{"ALTER SYSTEM SET default_transaction_read_only = " + v, "SELECT pg_reload_conf()"}
		if ro && provider.BoolParam(r.Params, "terminate_sessions", true) {
			pl.Statements = append(pl.Statements, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()")
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d client session(s) will be ended; applications reconnect to a read-only server", st.sessions))
		}
		if ro {
			pl.Warnings = append(pl.Warnings, "every write to this server fails until it is unfenced")
		} else {
			pl.Warnings = append(pl.Warnings, "unfencing a former primary while another server is primary causes split brain; re-seed it as a standby first")
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "postgres.server", ProviderRef: ref, Detail: "default_transaction_read_only -> " + v}}
		return pl, nil
	}
	// postgres.promote
	if !st.inRecovery {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "postgres.server", ProviderRef: ref, Detail: "the server is not a standby (already primary)"}}
		return pl, nil
	}
	expect := provider.StringParam(r.Params, "expect_lsn")
	allowLoss := provider.BoolParam(r.Params, "allow_data_loss", false)
	wait := time.Duration(provider.IntParam(r.Params, "wait_s", 30)) * time.Second
	if wait < 0 || wait > 10*time.Minute {
		return nil, provider.Business("wait_s must be 0-600")
	}
	if expect != "" {
		want, err := parseLSN(expect)
		if err != nil {
			return nil, provider.Business("%s", err.Error())
		}
		deadline := time.Now().Add(wait)
		for {
			got, _ := parseLSN(st.replayLSN)
			if got >= want || time.Now().After(deadline) {
				missing := uint64(0)
				if want > got {
					missing = want - got
				}
				pl.Facts["rpo_bytes"] = missing
				break
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
			if st, err = readReplState(ctx, conn); err != nil {
				return nil, err
			}
		}
	}
	pl.Facts["receive_lsn"], pl.Facts["replay_lsn"], pl.Facts["wal_receiver"] = st.receiveLSN, st.replayLSN, st.receiver
	if st.replayDelayS != nil {
		pl.Facts["replay_delay_s"] = *st.replayDelayS
	}
	switch {
	case expect == "" && !allowLoss:
		return nil, provider.Business("the primary's final WAL position is unknown: fence the primary and pass its wal_lsn as expect_lsn, or set allow_data_loss")
	case expect != "" && pl.Facts["rpo_bytes"].(uint64) > 0 && !allowLoss:
		return nil, provider.Business("the standby has not replayed %s after %s (%d bytes behind, at %s); promoting now would lose committed data. Set allow_data_loss to promote anyway",
			expect, wait, pl.Facts["rpo_bytes"], st.replayLSN)
	}
	if expect == "" || pl.Facts["rpo_bytes"].(uint64) > 0 {
		pl.Warnings = append(pl.Warnings, "data loss accepted (allow_data_loss): transactions the standby has not received are lost")
	}
	if st.receiver == "streaming" {
		pl.Warnings = append(pl.Warnings, "the standby is still streaming from its primary; make sure that primary is fenced or down to avoid split brain")
	}
	pl.Statements = []string{"SELECT pg_promote(true, 60)"}
	pl.Changes = []provider.PlannedChange{{Action: "update", Type: "postgres.server", ProviderRef: ref, Detail: "promote standby at " + st.replayLSN + " to primary"}}
	return pl, nil
}

func (p *Provider) applyReplication(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.planReplication(ctx, c, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{pl.Changes[0].Detail}}, nil
	}
	conn, _, err := p.connect(ctx, c, "")
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	res := &provider.ApplyResult{Applied: true}
	for _, stmt := range pl.Statements {
		if strings.HasPrefix(stmt, "SELECT pg_promote") {
			var ok bool
			if err := conn.QueryRow(ctx, stmt).Scan(&ok); err != nil {
				return nil, classify("promote", err)
			}
			if !ok {
				return nil, provider.Transient("pg_promote did not finish within 60 seconds", nil)
			}
		} else if _, err := conn.Exec(ctx, stmt); err != nil {
			return nil, classify("apply", err)
		}
		res.Output = append(res.Output, "executed: "+stmt)
	}
	return res, nil
}

func (p *Provider) verifyReplication(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	conn, _, err := p.connect(ctx, c, "")
	if err != nil {
		return &provider.VerifyResult{Outcome: provider.Inconclusive, Checks: []provider.Check{{Name: "connect", Detail: err.Error()}}}, nil
	}
	defer conn.Close(ctx)
	st, err := readReplState(ctx, conn)
	if err != nil {
		return &provider.VerifyResult{Outcome: provider.Inconclusive, Checks: []provider.Check{{Name: "read state", Detail: err.Error()}}}, nil
	}
	canWrite, probe := writeProbe(ctx, conn)
	v := &provider.VerifyResult{Facts: map[string]any{"in_recovery": st.inRecovery, "read_only": st.readOnly}}
	if r.Operation == "postgres.set_read_only" {
		ro := provider.BoolParam(r.Params, "read_only", true)
		v.Checks = append(v.Checks, provider.Check{Name: "default_transaction_read_only", Passed: st.readOnly == ro, Detail: fmt.Sprintf("%v, wanted %v", st.readOnly, ro)},
			provider.Check{Name: map[bool]string{true: "writes are refused", false: "writes succeed"}[ro], Passed: canWrite != ro, Detail: probe})
		v.Facts["wal_lsn"] = st.walLSN
	} else {
		// The WAL file name starts with the timeline in hex; pg_control_checkpoint() lags
		// until the first checkpoint after promotion.
		var tl int64
		var walFile string
		if conn.QueryRow(ctx, `SELECT pg_walfile_name(pg_current_wal_insert_lsn())`).Scan(&walFile) == nil && len(walFile) >= 8 {
			tl, _ = strconv.ParseInt(walFile[:8], 16, 64)
		}
		v.Checks = append(v.Checks, provider.Check{Name: "pg_is_in_recovery() is false", Passed: !st.inRecovery},
			provider.Check{Name: "writes succeed", Passed: canWrite, Detail: probe})
		v.Facts["wal_lsn"], v.Facts["timeline"] = st.walLSN, tl
	}
	v.Outcome = provider.Verified
	for _, ch := range v.Checks {
		if !ch.Passed {
			v.Outcome = provider.VerifyFailed
		}
	}
	return v, nil
}

package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/backup"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- backup policies (CAP-BDR-001) ----

func (s *Server) listBackupPolicies(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRead)
	if t == nil {
		return
	}
	var out []backup.Policy
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.Backups.Policies(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func (s *Server) createBackupPolicy(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupWrite)
	if t == nil {
		return
	}
	var in backup.PolicyInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var owner *string
	if t.P.UserID != "" {
		owner = &t.P.UserID
	}
	var p *backup.Policy
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		p, err = s.Backups.CreatePolicy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), owner, in)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, map[string]any{"policy": p})
}

func (s *Server) getBackupPolicy(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRead)
	if t == nil {
		return
	}
	var p *backup.Policy
	var recent []backup.Backup
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if p, err = s.Backups.GetPolicy(r.Context(), tx, r.PathValue("id")); err != nil {
			return err
		}
		recent, err = s.Backups.List(r.Context(), tx, backup.Filter{PolicyID: p.ID, Limit: 20})
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"policy": p, "backups": orEmpty(recent)})
}

func (s *Server) updateBackupPolicy(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupWrite)
	if t == nil {
		return
	}
	var in backup.PolicyInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var p *backup.Policy
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		p, err = s.Backups.UpdatePolicy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"policy": p})
}

func (s *Server) runBackupPolicy(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupWrite)
	if t == nil {
		return
	}
	s.startBackup(w, r, t, backup.StartInput{PolicyID: r.PathValue("id")})
}

// ---- backups (CAP-BDR-006/009, DAT-006) ----

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupWrite)
	if t == nil {
		return
	}
	var in backup.StartInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	s.startBackup(w, r, t, in)
}

func (s *Server) startBackup(w http.ResponseWriter, r *http.Request, t *tenantCtx, in backup.StartInput) {
	var b *backup.Backup
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		b, err = s.Backups.Start(r.Context(), tx, t.Org.ID, t.Org.CellID, "manual", t.actor(), in)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, map[string]any{"backup": b})
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.BackupRead)
	if t == nil {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	var out []backup.Backup
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Backups.List(r.Context(), tx, backup.Filter{Before: before, PolicyID: q.Get("policy_id"), ConnectionID: q.Get("connection_id"), Status: q.Get("status"), Limit: limit})
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

func (s *Server) getBackup(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRead)
	if t == nil {
		return
	}
	var b *backup.Backup
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		b, err = s.Backups.Get(r.Context(), tx, r.PathValue("id"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"backup": b})
}

func (s *Server) verifyBackup(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupWrite)
	if t == nil {
		return
	}
	var run *backup.RestoreRun
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		run, err = s.Backups.Verify(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, map[string]any{"restore": run})
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRestore)
	if t == nil {
		return
	}
	var in backup.RestoreInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var run *backup.RestoreRun
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		run, err = s.Backups.Restore(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, map[string]any{"restore": run})
}

func (s *Server) getRestore(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRead)
	if t == nil {
		return
	}
	var run *backup.RestoreRun
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		run, err = s.Backups.GetRestore(r.Context(), tx, r.PathValue("id"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"restore": run})
}

func (s *Server) listRestores(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRead)
	if t == nil {
		return
	}
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	var out []backup.RestoreRun
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Backups.Restores(r.Context(), tx, "", before, 200)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": orEmpty(out)})
}

// ---- RPO/RTO and coverage (CAP-BDR-012/016) ----

func (s *Server) backupReport(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRead)
	if t == nil {
		return
	}
	now := time.Now().UTC()
	var out []backup.PolicyReport
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.Backups.Report(r.Context(), tx, now); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	counts := map[string]int{}
	for _, p := range out {
		counts[p.Status]++
	}
	httpx.JSON(w, 200, map[string]any{"generated_at": now, "policies": orEmpty(out), "by_status": counts})
}

func (s *Server) backupCoverage(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRead)
	if t == nil {
		return
	}
	var out []backup.Coverage
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.Backups.Coverage(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	counts := map[string]int{}
	for _, c := range out {
		counts[c.Status]++
	}
	httpx.JSON(w, 200, map[string]any{"connections": orEmpty(out), "by_status": counts})
}

// ---- worker artifact transfer (CAP-BDR-008) ----

// workerPutArtifact receives the plaintext archive of the backup the leased job is taking,
// encrypts it with the tenant key and stores it. No other backup can be written.
func (s *Server) workerPutArtifact(w http.ResponseWriter, r *http.Request) {
	job, err := s.Engine.LeasedJob(r.Context(), r.PathValue("id"), workerID(r), jobAttempt(r))
	if err != nil {
		s.leaseErr(w, r, err)
		return
	}
	id, err := backup.ArtifactJob(job, true)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	// Artifacts can take longer than the server-wide read timeout; the lease bounds them.
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	store := func() (string, int64, error) { return s.Backups.StoreArtifact(r.Context(), job.TenantID, id, r.Body) }
	if job.Kind == jobs.KindBackupRecover {
		var in jobs.BackupCopyInput
		_ = json.Unmarshal(job.Input, &in)
		store = func() (string, int64, error) {
			return s.Backups.RecoverArtifact(r.Context(), job.TenantID, id, in.CopyID, r.Body)
		}
	}
	sum, n, err := store()
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"sha256": sum, "bytes": n})
}

// workerGetArtifact streams the decrypted archive of the backup the leased restore job
// references. On tampering the response is aborted so the restore cannot commit.
func (s *Server) workerGetArtifact(w http.ResponseWriter, r *http.Request) {
	job, err := s.Engine.LeasedJob(r.Context(), r.PathValue("id"), workerID(r), jobAttempt(r))
	if err != nil {
		s.leaseErr(w, r, err)
		return
	}
	id, err := backup.ArtifactJob(job, false)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	sw := &startedWriter{w: w}
	if job.Kind == jobs.KindBackupCopy {
		// Offsite copies get the encrypted artifact; its checksum follows as a trailer.
		w.Header().Set("Trailer", "X-Aether-Artifact-Sha256")
		sum, err := s.Backups.RawArtifact(r.Context(), job.TenantID, id, sw)
		if err != nil {
			if !sw.started {
				httpx.Fail(w, r, mapErr(err))
				return
			}
			s.Log.Error("backup artifact copy stream aborted", "backup", id, "err", err)
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("X-Aether-Artifact-Sha256", sum)
		return
	}
	if err := s.Backups.OpenArtifact(r.Context(), job.TenantID, id, sw); err != nil {
		if !sw.started {
			httpx.Fail(w, r, mapErr(err))
			return
		}
		s.Log.Error("backup artifact stream aborted", "backup", id, "err", err)
		panic(http.ErrAbortHandler)
	}
}

type startedWriter struct {
	w       http.ResponseWriter
	started bool
}

func (s *startedWriter) Write(p []byte) (int, error) {
	s.started = true
	return s.w.Write(p)
}

// ---- offsite and immutable copies (CAP-BDR-003/004) ----

func (s *Server) copyBackup(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupWrite)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in *backup.Offsite
	if r.ContentLength != 0 {
		var o backup.Offsite
		if err := httpx.Decode(r, &o); err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if o.ConnectionID != "" {
			in = &o
		}
	}
	var c *backup.Copy
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		c, err = s.Backups.StartCopy(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, in)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, map[string]any{"copy": c})
}

func (s *Server) recoverBackupCopy(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BackupRestore)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	if !ids.Valid(r.PathValue("copy")) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	var c *backup.Copy
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		c, err = s.Backups.StartRecover(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, r.PathValue("copy"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, map[string]any{"copy": c})
}

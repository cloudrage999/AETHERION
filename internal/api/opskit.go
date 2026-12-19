package api

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/opskit"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

// applyOpsKit sets up observability and backups for a service (CAP-S2P-016). Each part needs
// the permission its own endpoint needs, so the kit grants nothing extra.
func (s *Server) applyOpsKit(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[opskit.Input](w, r)
	if !ok {
		return
	}
	status := 201
	if in.DryRun {
		status = 200
	}
	s.opsTx(w, r, authz.OpsConfigure, status, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if in.Backup != nil && !t.can(authz.BackupWrite) {
			return nil, httpx.Errorf(403, "forbidden", "backup policies and DR plans need %s", authz.BackupWrite)
		}
		if in.Dashboard != nil && !t.can(authz.ChangeCreate) {
			return nil, httpx.Errorf(403, "forbidden", "the dashboard is a change request and needs %s", authz.ChangeCreate)
		}
		return s.OpsKit.Apply(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), r.PathValue("id"), in)
	})
}

package api

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/extensions"
	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

func pkgName(r *http.Request) string { return r.PathValue("ns") + "/" + r.PathValue("name") }

func (s *Server) extRead(w http.ResponseWriter, r *http.Request, fn func(t *tenantCtx, tx pgx.Tx) (any, error)) {
	s.opsTx(w, r, authz.ExtRead, 200, fn)
}

// ---- registry ----

func (s *Server) searchExtensions(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Extensions.Search(r.Context(), tx, t.Org.ID, r.URL.Query().Get("q"), r.URL.Query().Get("scope"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

// discoveredExtensions lists packages found by package discovery sources (CAP-EXT-014).
func (s *Server) discoveredExtensions(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	switch kind {
	case "", "extension", "helm_chart", "container_image", "release":
	default:
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "kind must be extension, helm_chart, container_image or release"))
		return
	}
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Extensions.DiscoveredPackages(r.Context(), tx, t.Org.ID, kind)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) getExtension(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.GetPackage(r.Context(), tx, t.Org.ID, pkgName(r))
	})
}

func (s *Server) getExtensionVersion(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Version(r.Context(), tx, t.Org.ID, pkgName(r), r.PathValue("version"))
	})
}

func (s *Server) extensionTrust(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.TrustScore(r.Context(), tx, t.Org.ID, pkgName(r), r.PathValue("version"))
	})
}

func (s *Server) publishExtension(w http.ResponseWriter, r *http.Request) {
	// Modules are larger than ordinary bodies: allow the 16 MiB module limit plus base64 overhead.
	var in extensions.PublishInput
	dec := json.NewDecoder(io.LimitReader(r.Body, extensions.MaxModule*4/3+1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "invalid JSON body: %v", err))
		return
	}
	s.opsTx(w, r, authz.ExtPublish, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Publish(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

type extReason struct {
	Reason string `json:"reason"`
}

func (s *Server) yankExtension(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[extReason](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtPublish, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := s.Extensions.Yank(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), pkgName(r), r.PathValue("version"), in.Reason); err != nil {
			return nil, err
		}
		return s.Extensions.Version(r.Context(), tx, t.Org.ID, pkgName(r), r.PathValue("version"))
	})
}

func (s *Server) revokeExtension(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[extReason](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.ExtPublish)
	if t == nil {
		return
	}
	v, n, err := s.Extensions.Revoke(r.Context(), t.Org.ID, t.actor(), pkgName(r), r.PathValue("version"), "", in.Reason)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"versions_revoked": v, "installs_revoked": n})
}

func (s *Server) revokeExtensionKey(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[extReason](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.ExtPublish)
	if t == nil {
		return
	}
	v, n, err := s.Extensions.Revoke(r.Context(), t.Org.ID, t.actor(), "", "", r.PathValue("id"), in.Reason)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"versions_revoked": v, "installs_revoked": n})
}

func (s *Server) listExtNamespaces(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Extensions.Namespaces(r.Context(), tx, t.Org.ID)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) claimExtNamespace(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Name string `json:"name"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtPublish, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.ClaimNamespace(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.Name)
	})
}

func (s *Server) getExtNamespace(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Namespace(r.Context(), tx, t.Org.ID, r.PathValue("name"))
	})
}

func (s *Server) addExtKey(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		PublicKey string `json:"public_key"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtPublish, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.AddKey(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("name"), in.PublicKey)
	})
}

// verifyExtNamespace marks a publisher verified; only platform administrators may.
func (s *Server) verifyExtNamespace(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Verified bool `json:"verified"`
	}](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.ExtRead)
	if t == nil {
		return
	}
	if !t.P.PlatformAdmin {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only platform administrators verify publishers"))
		return
	}
	if err := s.Extensions.VerifyNamespace(r.Context(), t.actor(), r.PathValue("name"), in.Verified); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Namespace(r.Context(), tx, t.Org.ID, r.PathValue("name"))
	})
}

// ---- installs ----

func (s *Server) listExtInstalls(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Extensions.Installs(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) installExtension(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[extensions.InstallInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtInstall, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Install(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
	})
}

func (s *Server) getExtInstall(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.GetInstall(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) uninstallExtension(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ExtInstall, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return map[string]any{"uninstalled": true}, s.Extensions.Uninstall(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) upgradeExtension(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[extensions.UpgradeInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtInstall, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Upgrade(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in)
	})
}

func (s *Server) promoteExtension(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.ExtInstall, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Promote(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
	})
}

func (s *Server) rollbackExtension(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[extReason](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtInstall, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if _, err := s.Extensions.Rollback(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Reason); err != nil {
			return nil, err
		}
		return s.Extensions.GetInstall(r.Context(), tx, r.PathValue("id"))
	})
}

func (s *Server) setExtStatus(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		in, ok := decodeInto[extReason](w, r)
		if !ok {
			return
		}
		s.opsTx(w, r, authz.ExtInstall, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			return s.Extensions.SetStatus(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), enabled, in.Reason)
		})
	}
}

func (s *Server) configureExtension(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Config           map[string]any `json:"config"`
		WebhookSecretRef *string        `json:"webhook_secret_ref"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtInstall, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Configure(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Config, in.WebhookSecretRef)
	})
}

func (s *Server) invokeExtension(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Payload json.RawMessage `json:"payload"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtInvoke, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.Invoke(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), "manual", "", in.Payload)
	})
}

func (s *Server) listExtInvocations(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.Extensions.Invocations(r.Context(), tx, r.PathValue("id"), before, httpx.QueryInt(r, "limit", 50, 1, 500))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) getExtInvocation(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.Extensions.GetInvocation(r.Context(), tx, r.PathValue("id"))
	})
}

// extensionWebhook receives a signed webhook for an install (no session: the HMAC signature
// with the install's webhook secret authenticates it).
func (s *Server) extensionWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, extensions.MaxPayload+1))
	if err != nil || len(body) > extensions.MaxPayload {
		httpx.Fail(w, r, httpx.Errorf(413, "too_large", "webhook body is limited to 64 KiB"))
		return
	}
	tenant, cell, err := s.Extensions.WebhookTarget(r.Context(), r.PathValue("id"))
	if err != nil {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return
	}
	var out *extensions.Invocation
	if err := s.DB.InTenant(r.Context(), tenant, func(tx pgx.Tx) error {
		out, err = s.Extensions.Webhook(r.Context(), tx, tenant, cell, r.PathValue("id"), r.Header.Get("X-Aether-Signature"), r.Header.Get("X-Aether-Delivery"), body)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 202, map[string]any{"invocation_id": out.ID, "status": out.Status})
}

// workerExtension hands the worker the module and the brokered secret configuration of
// exactly the extension job it holds.
func (s *Server) workerExtension(w http.ResponseWriter, r *http.Request) {
	job, err := s.Engine.LeasedJob(r.Context(), r.PathValue("id"), workerID(r), jobAttempt(r))
	if err != nil {
		s.leaseErr(w, r, err)
		return
	}
	mod, secrets, err := s.Extensions.JobModule(r.Context(), job)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, 200, map[string]any{"module": base64.StdEncoding.EncodeToString(mod), "secrets": secrets})
}

// listExtensionUI returns the console pages of active installs (CAP-EXT-009).
func (s *Server) listExtensionUI(w http.ResponseWriter, r *http.Request) {
	s.extRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		cs, err := s.Extensions.UIContributions(r.Context(), tx)
		return map[string]any{"items": cs}, err
	})
}

// submitExtensionUI submits a contributed page's form; for an entity panel the entity is
// read here and only its identity is passed to the extension.
func (s *Server) submitExtensionUI(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Form     map[string]any `json:"form"`
		EntityID string         `json:"entity_id"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.ExtInvoke, 202, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		var ent map[string]any
		if in.EntityID != "" {
			if !t.can(authz.InventoryRead) {
				return nil, httpx.Errorf(403, "forbidden", "an entity panel needs %s", authz.InventoryRead)
			}
			e, err := inventory.Get(r.Context(), tx, in.EntityID)
			if err != nil {
				return nil, err
			}
			ent = map[string]any{"id": e.ID, "type": e.Type, "name": e.Name, "provider": e.Provider, "provider_ref": e.ProviderRef, "lifecycle_state": e.LifecycleState}
		}
		if in.Form == nil {
			in.Form = map[string]any{}
		}
		return s.Extensions.SubmitUI(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), r.PathValue("page"), in.Form, ent)
	})
}

package api

import (
	"io"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/pm"
)

func (t *tenantCtx) viewer() pm.Viewer {
	return pm.Viewer{Actor: t.actor(), UserID: t.P.UserID, Role: t.Org.Role}
}

func itemFilter(r *http.Request) pm.ItemFilter {
	q := r.URL.Query()
	return pm.ItemFilter{Status: q.Get("status"), Type: q.Get("type"), AssigneeID: q.Get("assignee_id"), SprintID: q.Get("sprint_id"),
		MilestoneID: q.Get("milestone_id"), ParentID: q.Get("parent_id"), Label: q.Get("label"), Text: q.Get("q"), ProjectID: q.Get("project_id"),
		Limit: httpx.QueryInt(r, "limit", 200, 1, 1000)}
}

func (s *Server) pmRead(w http.ResponseWriter, r *http.Request, fn func(t *tenantCtx, tx pgx.Tx) (any, error)) {
	s.opsTx(w, r, authz.WorkRead, 200, fn)
}

func (s *Server) getPMSettings(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.PM.GetSettings(r.Context(), tx) })
}

func (s *Server) setPMSettings(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		KeyPrefix string `json:"key_prefix"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.PM.SetKeyPrefix(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in.KeyPrefix)
	})
}

func (s *Server) listItems(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		f := itemFilter(r)
		f.Before = before
		if r.URL.Query().Get("mine") == "true" {
			f.AssigneeID = t.P.UserID
		}
		out, err := s.PM.Items(r.Context(), tx, f)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createItem(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[pm.ItemInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.PM.CreateItem(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"item": x}, err
	})
}

func (s *Server) getItem(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.PM.Item(r.Context(), tx, r.PathValue("key"))
		return map[string]any{"item": x}, err
	})
}

func (s *Server) updateItem(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[pm.ItemInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.PM.UpdateItem(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("key"), in)
		return map[string]any{"item": x}, err
	})
}

func (s *Server) moveItem(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Status string `json:"status"`
		After  string `json:"after"`
		Before string `json:"before"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.PM.Move(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("key"), in.Status, in.After, in.Before)
		return map[string]any{"item": x}, err
	})
}

func (s *Server) addItemDependency(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := s.PM.AddDependency(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("key"), r.PathValue("dep")); err != nil {
			return nil, err
		}
		x, err := s.PM.Item(r.Context(), tx, r.PathValue("key"))
		return map[string]any{"item": x}, err
	})
}

func (s *Server) removeItemDependency(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		if err := s.PM.RemoveDependency(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("key"), r.PathValue("dep")); err != nil {
			return nil, err
		}
		x, err := s.PM.Item(r.Context(), tx, r.PathValue("key"))
		return map[string]any{"item": x}, err
	})
}

func (s *Server) workBoard(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.PM.Board(r.Context(), tx, itemFilter(r)) })
}

func (s *Server) workRoadmap(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Roadmap(r.Context(), tx)
		return map[string]any{"epics": out}, err
	})
}

func (s *Server) workGantt(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Gantt(r.Context(), tx, r.URL.Query().Get("milestone_id"))
		return map[string]any{"tasks": out}, err
	})
}

func (s *Server) workVelocity(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.PM.Velocity(r.Context(), tx) })
}

func (s *Server) listMilestones(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Milestones(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createMilestone(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[pm.MilestoneInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		m, err := s.PM.CreateMilestone(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"milestone": m}, err
	})
}

func (s *Server) listSprints(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Sprints(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createSprint(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[pm.SprintInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.PM.CreateSprint(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		return map[string]any{"sprint": x}, err
	})
}

func (s *Server) startSprint(w http.ResponseWriter, r *http.Request) {
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, err := s.PM.StartSprint(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
		return map[string]any{"sprint": x}, err
	})
}

func (s *Server) closeSprint(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		CarryTo string `json:"carry_to"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		x, moved, err := s.PM.CloseSprint(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.CarryTo)
		return map[string]any{"sprint": x, "carried_over": moved}, err
	})
}

func (s *Server) listComments(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Comments(r.Context(), tx, r.PathValue("key"), r.URL.Query().Get("kind"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) addComment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Kind string `json:"kind"`
		Body string `json:"body"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.PM.AddComment(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, r.PathValue("key"), in.Kind, in.Body)
		return map[string]any{"comment": c}, err
	})
}

func (s *Server) editComment(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Body string `json:"body"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.PM.EditComment(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), in.Body)
		return map[string]any{"comment": c}, err
	})
}

func (s *Server) listWorkDecisions(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Decisions(r.Context(), tx, before, httpx.QueryInt(r, "limit", 100, 1, 500))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) itemActivity(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Activity(r.Context(), tx, r.PathValue("key"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) listItemApprovals(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Approvals(r.Context(), tx, r.PathValue("key"), "", r.URL.Query().Get("status"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) myApprovals(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		status := r.URL.Query().Get("status")
		if status == "" {
			status = "pending"
		}
		out, err := s.PM.Approvals(r.Context(), tx, "", t.P.UserID, status)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) requestItemApproval(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		ApproverID string `json:"approver_id"`
		Note       string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.PM.RequestApproval(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, r.PathValue("key"), in.ApproverID, in.Note)
		return map[string]any{"approval": a}, err
	})
}

func (s *Server) decideItemApproval(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkRead, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.PM.DecideApproval(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), t.P.UserID, r.PathValue("id"), in.Decision, in.Note)
		return map[string]any{"approval": a}, err
	})
}

func (s *Server) listAttachments(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Attachments(r.Context(), tx, r.PathValue("key"))
		return map[string]any{"items": orEmpty(out)}, err
	})
}

// uploadAttachment takes the file as the raw body; ?name= gives its file name.
func (s *Server) uploadAttachment(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, pm.MaxAttachment+1))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_request", "could not read the file"))
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		a, err := s.PM.Attach(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("key"), r.URL.Query().Get("name"), r.Header.Get("Content-Type"), data)
		return map[string]any{"attachment": a}, err
	})
}

func (s *Server) downloadAttachment(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.WorkRead)
	if t == nil {
		return
	}
	var a *pm.Attachment
	var data []byte
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		a, data, err = s.PM.Download(r.Context(), tx, r.PathValue("id"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Content-Type", a.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(a.Name, `"`, "")+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Digest", "sha-256="+a.SHA256)
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (s *Server) addItemLink(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[pm.Link](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		l, err := s.PM.AddLink(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("key"), in)
		return map[string]any{"link": l}, err
	})
}

func (s *Server) traceItem(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) { return s.PM.Trace(r.Context(), tx, r.PathValue("key")) })
}

func (s *Server) listDocs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Docs(r.Context(), tx, t.viewer(), pm.DocFilter{Kind: q.Get("kind"), Status: q.Get("status"), ServiceID: q.Get("service_id"),
			Text: q.Get("q"), Stale: q.Get("review_overdue") == "true"})
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createDoc(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[pm.DocInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.PM.CreateDoc(r.Context(), tx, t.Org.ID, t.Org.CellID, t.viewer(), in)
		return map[string]any{"doc": d}, err
	})
}

func (s *Server) getDoc(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.PM.Doc(r.Context(), tx, t.viewer(), r.PathValue("slug"), httpx.QueryInt(r, "version", 0, 0, 1<<30))
		return map[string]any{"doc": d}, err
	})
}

func (s *Server) updateDoc(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[pm.DocInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		d, err := s.PM.UpdateDoc(r.Context(), tx, t.Org.ID, t.Org.CellID, t.viewer(), r.PathValue("slug"), in)
		return map[string]any{"doc": d}, err
	})
}

func (s *Server) docVersions(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.DocVersions(r.Context(), tx, t.viewer(), r.PathValue("slug"))
		return map[string]any{"items": out}, err
	})
}

func (s *Server) exportMkDocs(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.WorkRead)
	if t == nil {
		return
	}
	var data []byte
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		data, _, err = s.PM.ExportMkDocs(r.Context(), tx, t.viewer(), r.URL.Query().Get("site_name"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="knowledge-`+t.Org.Slug+`-mkdocs.zip"`)
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

func (s *Server) importDocs(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Files []pm.ImportFile `json:"files"`
	}](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkWrite, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		return s.PM.ImportMarkdown(r.Context(), tx, t.Org.ID, t.Org.CellID, t.viewer(), in.Files)
	})
}

func (s *Server) listConnectors(w http.ResponseWriter, r *http.Request) {
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Connectors(r.Context(), tx)
		return map[string]any{"items": orEmpty(out)}, err
	})
}

func (s *Server) createConnector(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[pm.ConnectorInput](w, r)
	if !ok {
		return
	}
	s.opsTx(w, r, authz.WorkManage, 201, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		c, err := s.PM.CreateConnector(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), in)
		if err != nil {
			return nil, err
		}
		return map[string]any{"connector": c, "inbound_url": "/api/v1/hooks/work/" + c.ID}, nil
	})
}

func (s *Server) connectorDeliveries(w http.ResponseWriter, r *http.Request) {
	before, ok := beforeID(w, r)
	if !ok {
		return
	}
	s.pmRead(w, r, func(t *tenantCtx, tx pgx.Tx) (any, error) {
		out, err := s.PM.Deliveries(r.Context(), tx, r.PathValue("id"), before)
		return map[string]any{"items": out}, err
	})
}

func (s *Server) connectorAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.opsTx(w, r, authz.WorkManage, 200, func(t *tenantCtx, tx pgx.Tx) (any, error) {
			if action == "retry" {
				n, err := s.PM.RetryDead(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"))
				return map[string]any{"requeued": n}, err
			}
			c, err := s.PM.SetConnectorEnabled(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), r.PathValue("id"), action == "enable")
			return map[string]any{"connector": c}, err
		})
	}
}

// workInbound accepts signed issue updates from ticketing tools (two-way sync).
func (s *Server) workInbound(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid_body", "could not read body"))
		return
	}
	tenant, cell, c, err := s.PM.ConnectorTenant(r.Context(), r.PathValue("id"))
	if err != nil {
		httpx.Fail(w, r, httpx.Errorf(404, "not_found", "not found"))
		return
	}
	if err := s.PM.VerifyInbound(r.Context(), tenant, c, body, r.Header.Get("X-Hub-Signature-256")); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	if !c.Enabled {
		httpx.Fail(w, r, httpx.Errorf(409, "conflict", "connector is disabled"))
		return
	}
	in, err := pm.ParseInbound(c.Kind, body)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	var out map[string]any
	if err := s.DB.InTenant(r.Context(), tenant, func(tx pgx.Tx) error {
		x, result, err := s.PM.ApplyInbound(r.Context(), tx, tenant, cell, c, in)
		out = map[string]any{"result": result}
		if x != nil {
			out["key"] = x.Key
		}
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, out)
}

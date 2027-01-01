// Package preview runs ephemeral preview environments for pull and merge requests
// (CAP-DEV-012). A pipeline opts in with a signed blueprint, its bindings and a TTL. A verified
// webhook for an opened, reopened or updated request installs a fresh environment for the head
// commit (superseding and tearing down the previous one); closing or merging the request tears
// it down. Every preview also expires on its TTL through the normal reconciler, so a missed
// close event cannot leave one running.
package preview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// Service wires previews.
type Service struct {
	Environments *environment.Service
}

// Settings enable previews for a pipeline.
type Settings struct {
	PipelineID  string            `json:"pipeline_id"`
	BlueprintID string            `json:"blueprint_id"`
	Inputs      map[string]any    `json:"inputs"`
	Bindings    map[string]string `json:"bindings"`
	TTLHours    int               `json:"ttl_hours"`
	Enabled     *bool             `json:"enabled"`
	UpdatedBy   string            `json:"updated_by,omitempty"`
	UpdatedAt   *time.Time        `json:"updated_at,omitempty"`
}

// PutSettings stores preview settings; the caller becomes the owner of previews it creates.
func (s *Service) PutSettings(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, pipelineID string, in Settings) (*Settings, error) {
	var ok bool
	if !ids.Valid(pipelineID) || tx.QueryRow(ctx, `SELECT true FROM dl_pipelines WHERE id=$1`, pipelineID).Scan(&ok) != nil {
		return nil, &Error{404, "pipeline not found"}
	}
	if !ids.Valid(in.BlueprintID) {
		return nil, &Error{400, "blueprint_id is required"}
	}
	var types []string
	var published bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(ARRAY(SELECT jsonb_array_elements_text(spec->'constraints'->'environment_types')), '{}'), status='published' FROM blueprints WHERE id=$1`, in.BlueprintID).
		Scan(&types, &published); err != nil {
		return nil, &Error{400, "blueprint not found"}
	}
	if !published {
		return nil, &Error{400, "previews install only published (signed) blueprints"}
	}
	allowed := len(types) == 0
	for _, t := range types {
		allowed = allowed || t == "preview"
	}
	if !allowed {
		return nil, &Error{400, "the blueprint does not allow the preview environment type"}
	}
	if in.TTLHours <= 0 || in.TTLHours > 168 {
		return nil, &Error{400, "ttl_hours must be between 1 and 168"}
	}
	if len(in.Bindings) == 0 {
		return nil, &Error{400, "bindings are required"}
	}
	if in.Inputs == nil {
		in.Inputs = map[string]any{}
	}
	enabled := in.Enabled == nil || *in.Enabled
	if _, err := tx.Exec(ctx, `INSERT INTO dl_preview_settings(pipeline_id,tenant_id,cell_id,blueprint_id,inputs,bindings,ttl_hours,enabled,owner_id,updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (pipeline_id) DO UPDATE SET blueprint_id=EXCLUDED.blueprint_id, inputs=EXCLUDED.inputs, bindings=EXCLUDED.bindings, ttl_hours=EXCLUDED.ttl_hours,
		  enabled=EXCLUDED.enabled, owner_id=EXCLUDED.owner_id, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		pipelineID, tenantID, cellID, in.BlueprintID, in.Inputs, in.Bindings, in.TTLHours, enabled, userID, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "preview.settings_put", Target: "pipeline:" + pipelineID, Outcome: "success",
		Payload: map[string]any{"blueprint_id": in.BlueprintID, "ttl_hours": in.TTLHours, "enabled": enabled}}); err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, tx, pipelineID)
}

// GetSettings returns a pipeline's preview settings.
func (s *Service) GetSettings(ctx context.Context, tx pgx.Tx, pipelineID string) (*Settings, error) {
	st := &Settings{PipelineID: pipelineID}
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT blueprint_id::text, inputs, bindings, ttl_hours, enabled, updated_by, updated_at FROM dl_preview_settings WHERE pipeline_id=$1`, pipelineID).
		Scan(&st.BlueprintID, &st.Inputs, &st.Bindings, &st.TTLHours, &enabled, &st.UpdatedBy, &st.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "previews are not configured for this pipeline"}
	}
	st.Enabled = &enabled
	return st, err
}

// Event is a normalized pull/merge request event.
type Event struct {
	Number  int    `json:"number"`
	Action  string `json:"action"` // open | update | close
	HeadSHA string `json:"head_sha"`
	Branch  string `json:"branch"`
	Author  string `json:"author"`
	Merged  bool   `json:"merged"`
	URL     string `json:"url"`
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// FromGitHubPullRequest parses a GitHub pull_request webhook. Unhandled actions return nil.
func FromGitHubPullRequest(body []byte) (*Event, error) {
	var p struct {
		Action string `json:"action"`
		Number int    `json:"number"`
		PR     *struct {
			Merged  bool   `json:"merged"`
			HTMLURL string `json:"html_url"`
			Head    struct {
				SHA string `json:"sha"`
				Ref string `json:"ref"`
			} `json:"head"`
			User struct {
				Login string `json:"login"`
			} `json:"user"`
		} `json:"pull_request"`
	}
	if err := json.Unmarshal(body, &p); err != nil || p.PR == nil || p.Number <= 0 {
		return nil, fmt.Errorf("not a GitHub pull_request event")
	}
	ev := &Event{Number: p.Number, HeadSHA: strings.ToLower(p.PR.Head.SHA), Branch: p.PR.Head.Ref, Author: p.PR.User.Login, Merged: p.PR.Merged, URL: p.PR.HTMLURL}
	switch p.Action {
	case "opened", "reopened", "ready_for_review":
		ev.Action = "open"
	case "synchronize":
		ev.Action = "update"
	case "closed":
		ev.Action = "close"
	default:
		return nil, nil
	}
	return ev, nil
}

// FromGitLabMergeRequest parses a GitLab "Merge Request Hook". Unhandled actions return nil.
func FromGitLabMergeRequest(body []byte) (*Event, error) {
	var p struct {
		Kind string `json:"object_kind"`
		User struct {
			Username string `json:"username"`
		} `json:"user"`
		Attrs *struct {
			IID        int    `json:"iid"`
			Action     string `json:"action"`
			URL        string `json:"url"`
			Source     string `json:"source_branch"`
			LastCommit struct {
				ID string `json:"id"`
			} `json:"last_commit"`
		} `json:"object_attributes"`
	}
	if err := json.Unmarshal(body, &p); err != nil || p.Kind != "merge_request" || p.Attrs == nil || p.Attrs.IID <= 0 {
		return nil, fmt.Errorf("not a GitLab merge request event")
	}
	ev := &Event{Number: p.Attrs.IID, HeadSHA: strings.ToLower(p.Attrs.LastCommit.ID), Branch: p.Attrs.Source, Author: p.User.Username, URL: p.Attrs.URL}
	switch p.Attrs.Action {
	case "open", "reopen":
		ev.Action = "open"
	case "update":
		ev.Action = "update"
	case "close":
		ev.Action = "close"
	case "merge":
		ev.Action, ev.Merged = "close", true
	default:
		return nil, nil
	}
	return ev, nil
}

// Preview is one preview environment.
type Preview struct {
	ID            string     `json:"id"`
	PipelineID    string     `json:"pipeline_id"`
	Number        int        `json:"number"`
	HeadSHA       string     `json:"head_sha"`
	Branch        string     `json:"branch"`
	Author        string     `json:"author"`
	EnvironmentID *string    `json:"environment_id"`
	Environment   *string    `json:"environment,omitempty"`
	EnvStatus     *string    `json:"environment_status,omitempty"`
	Status        string     `json:"status"` // active | superseded | closed | failed
	Detail        *string    `json:"detail,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	ClosedAt      *time.Time `json:"closed_at,omitempty"`
}

// Outcome reports what an event did.
type Outcome struct {
	Action     string   `json:"action"` // created | unchanged | torn_down | ignored | failed
	PreviewID  string   `json:"preview_id,omitempty"`
	Superseded []string `json:"superseded,omitempty"`
	Detail     string   `json:"detail,omitempty"`
}

// Handle applies a verified event for a pipeline.
func (s *Service) Handle(ctx context.Context, tx pgx.Tx, tenantID, cellID, pipelineID string, ev Event, requestID string) (*Outcome, error) {
	st, err := s.GetSettings(ctx, tx, pipelineID)
	if err != nil || !*st.Enabled {
		return &Outcome{Action: "ignored", Detail: "previews are not enabled for this pipeline"}, nil
	}
	var owner string
	if err := tx.QueryRow(ctx, `SELECT owner_id::text FROM dl_preview_settings WHERE pipeline_id=$1`, pipelineID).Scan(&owner); err != nil {
		return nil, err
	}
	actor := "system:preview"
	type live struct{ id, sha string }
	rows, err := tx.Query(ctx, `SELECT id, head_sha FROM dl_previews WHERE pipeline_id=$1 AND number=$2 AND status='active' FOR UPDATE`, pipelineID, ev.Number)
	if err != nil {
		return nil, err
	}
	active, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (live, error) {
		var l live
		return l, r.Scan(&l.id, &l.sha)
	})
	if err != nil {
		return nil, err
	}
	out := &Outcome{}
	retire := func(status, reason string) error {
		for _, a := range active {
			var envID *string
			if err := tx.QueryRow(ctx, `UPDATE dl_previews SET status=$2, closed_at=now() WHERE id=$1 RETURNING environment_id::text`, a.id, status).Scan(&envID); err != nil {
				return err
			}
			if envID != nil {
				if _, err := s.Environments.Teardown(ctx, tx, tenantID, cellID, *envID, actor, "system", reason, requestID); err != nil {
					var c *change.ErrConflict
					if !errors.As(err, &c) {
						return err
					}
				}
			}
			out.Superseded = append(out.Superseded, a.id)
		}
		return nil
	}
	switch ev.Action {
	case "close":
		reason := fmt.Sprintf("pull request #%d closed", ev.Number)
		if ev.Merged {
			reason = fmt.Sprintf("pull request #%d merged", ev.Number)
		}
		if err := retire("closed", reason); err != nil {
			return nil, err
		}
		out.Action = "torn_down"
		if len(active) == 0 {
			out.Action, out.Detail = "ignored", "no active preview"
		}
	case "open", "update":
		if !shaRe.MatchString(ev.HeadSHA) {
			return nil, &Error{400, "head commit SHA is missing or invalid"}
		}
		for _, a := range active {
			if a.sha == ev.HeadSHA {
				return &Outcome{Action: "unchanged", PreviewID: a.id}, nil
			}
		}
		if err := retire("superseded", fmt.Sprintf("pull request #%d updated to %s", ev.Number, ev.HeadSHA[:7])); err != nil {
			return nil, err
		}
		id := ids.New()
		name := fmt.Sprintf("pr%d-%s-%s", ev.Number, ev.HeadSHA[:7], strings.ReplaceAll(pipelineID, "-", "")[28:32])
		sp, err := tx.Begin(ctx) // a savepoint: a refused install must not abort the event
		if err != nil {
			return nil, err
		}
		env, err := s.Environments.Create(ctx, sp, tenantID, cellID, owner, actor, environment.Request{Name: name, Type: "preview", BlueprintID: st.BlueprintID,
			Inputs: st.Inputs, Bindings: st.Bindings, TTLHours: st.TTLHours, Owner: ev.Author}, requestID)
		status, detail := "active", ""
		var envID *string
		if err != nil {
			_ = sp.Rollback(ctx)
			status, detail = "failed", err.Error()
		} else {
			if err := sp.Commit(ctx); err != nil {
				return nil, err
			}
			envID = &env.ID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO dl_previews(id,tenant_id,cell_id,pipeline_id,number,head_sha,branch,author,url,environment_id,status,detail)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULLIF($12,''))`, id, tenantID, cellID, pipelineID, ev.Number, ev.HeadSHA, ev.Branch, ev.Author, ev.URL, envID, status, detail); err != nil {
			return nil, err
		}
		out.Action, out.PreviewID, out.Detail = map[string]string{"active": "created", "failed": "failed"}[status], id, detail
	default:
		return &Outcome{Action: "ignored"}, nil
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "system", Action: "preview." + out.Action, Target: "pipeline:" + pipelineID,
		Outcome: map[bool]string{true: "failure", false: "success"}[out.Action == "failed"], RequestID: requestID,
		Payload: map[string]any{"number": ev.Number, "head_sha": ev.HeadSHA, "author": ev.Author, "preview_id": out.PreviewID, "superseded": out.Superseded, "detail": out.Detail}}); err != nil {
		return nil, err
	}
	return out, nil
}

// List returns previews of a pipeline, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, pipelineID, number string, before string) ([]Preview, error) {
	n := -1
	if number != "" {
		v, err := strconv.Atoi(number)
		if err != nil {
			return nil, &Error{400, "number must be an integer"}
		}
		n = v
	}
	rows, err := tx.Query(ctx, `SELECT p.id, p.pipeline_id::text, p.number, p.head_sha, p.branch, p.author, p.environment_id::text, e.name, e.status, p.status, p.detail, p.created_at, p.closed_at
		FROM dl_previews p LEFT JOIN environments e ON e.id=p.environment_id WHERE p.pipeline_id=$1 AND ($2 < 0 OR p.number=$2) AND ($3='' OR (p.created_at,p.id) < (SELECT created_at,id FROM dl_previews WHERE id=nullif($3,'')::uuid)) ORDER BY p.created_at DESC, p.id DESC LIMIT 200`, pipelineID, n, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Preview, error) {
		var p Preview
		return p, r.Scan(&p.ID, &p.PipelineID, &p.Number, &p.HeadSHA, &p.Branch, &p.Author, &p.EnvironmentID, &p.Environment, &p.EnvStatus, &p.Status, &p.Detail, &p.CreatedAt, &p.ClosedAt)
	})
}

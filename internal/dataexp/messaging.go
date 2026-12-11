package dataexp

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// ---- Topic and queue explorer (CAP-DAT-009, CAP-DAT-010) ----
//
// The control plane records the request and the worker reads the broker. Replay and redrive
// are not here: they are provider operations (kafka.replay, rabbitmq.redrive) that go through
// the change pipeline with plan, policy, approval and verification.

// MsgRequest is an overview or a peek and its result.
type MsgRequest struct {
	ID           string                `json:"id"`
	ConnectionID string                `json:"connection_id"`
	Kind         string                `json:"kind"`
	Request      *provider.PeekRequest `json:"request,omitempty"`
	Status       string                `json:"status"`
	Result       json.RawMessage       `json:"result,omitempty"`
	Error        *string               `json:"error,omitempty"`
	RequestedBy  string                `json:"requested_by"`
	CreatedAt    time.Time             `json:"created_at"`
	FinishedAt   *time.Time            `json:"finished_at,omitempty"`
}

// SupportsMessaging reports whether a provider can be browsed as a broker.
func (s *Service) SupportsMessaging(providerName string) bool {
	p, ok := s.Registry.Get(providerName)
	if !ok {
		return false
	}
	_, ok = p.(provider.MessagingExplorer)
	return ok
}

// Browse queues an overview (peek == nil) or a peek of a broker connection.
func (s *Service) Browse(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, connectionID string, peek *provider.PeekRequest, corrID string) (*MsgRequest, error) {
	c, err := (&discovery.Service{Registry: s.Registry}).Get(ctx, tx, connectionID)
	if err != nil {
		return nil, notFound("connection")
	}
	if c.Status == "retired" {
		return nil, &Error{409, "connection is retired"}
	}
	if !s.SupportsMessaging(c.Provider) {
		return nil, bad("provider %s is not a message broker this explorer supports", c.Provider)
	}
	kind, jobKind := "overview", jobs.KindMsgOverview
	if peek != nil {
		if peek.Destination == "" {
			return nil, bad("destination is required")
		}
		peek.Clamp()
		kind, jobKind = "peek", jobs.KindMsgPeek
	}
	// Peeked payloads are kept for a day, then only the request and its metadata remain.
	if _, err := tx.Exec(ctx, `UPDATE msg_requests SET result=NULL WHERE kind='peek' AND result IS NOT NULL AND created_at < now() - interval '24 hours'`); err != nil {
		return nil, err
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "messaging."+kind, "connection:"+c.ID, corrID, actor)
	if err != nil {
		return nil, err
	}
	jobID, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolData, Kind: jobKind,
		Key: "messaging:" + id, Input: jobs.MsgInput{RequestID: id, Connection: c.Ref(), Peek: peek}, MaxAttempts: 2})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO msg_requests (id,tenant_id,cell_id,connection_id,kind,request,job_id,requested_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, c.ID, kind, peek, jobID, actor); err != nil {
		return nil, err
	}
	if peek != nil {
		// Who looked at which messages is part of the audit trail; the payloads are not.
		if err := s.audit(ctx, tx, tenantID, cellID, actor, "messaging.peek.requested", "connection:"+c.ID, "success",
			map[string]any{"request_id": id, "namespace": peek.Namespace, "destination": peek.Destination, "limit": peek.Limit}); err != nil {
			return nil, err
		}
	}
	return s.MsgRequest(ctx, tx, id)
}

// MsgRequest reads one request.
func (s *Service) MsgRequest(ctx context.Context, tx pgx.Tx, id string) (*MsgRequest, error) {
	var x MsgRequest
	var req []byte
	err := tx.QueryRow(ctx, `SELECT id::text, connection_id::text, kind, request, status, result, error, requested_by, created_at, finished_at FROM msg_requests WHERE id=$1`, id).
		Scan(&x.ID, &x.ConnectionID, &x.Kind, &req, &x.Status, &x.Result, &x.Error, &x.RequestedBy, &x.CreatedAt, &x.FinishedAt)
	if err == pgx.ErrNoRows {
		return nil, notFound("messaging request")
	}
	if err == nil && len(req) > 0 && string(req) != "null" {
		x.Request = &provider.PeekRequest{}
		err = json.Unmarshal(req, x.Request)
	}
	return &x, err
}

func (s *Service) onMsg(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.MsgInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE msg_requests SET status='succeeded', result=$2, error=NULL, finished_at=now() WHERE id=$1`, in.RequestID, result); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", "")
}

func (s *Service) onMsgFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.MsgInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE msg_requests SET status='failed', error=$2, finished_at=now() WHERE id=$1`, in.RequestID, msg); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}

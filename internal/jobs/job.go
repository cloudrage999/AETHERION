package jobs

import (
	"encoding/json"
	"time"
)

// Job is a unit of work for the execution plane.
type Job struct {
	ID             string          `json:"id"`
	TenantID       string          `json:"tenant_id"`
	CellID         string          `json:"cell_id"`
	RunID          string          `json:"run_id"`
	Pool           string          `json:"pool"`
	Kind           string          `json:"kind"`
	Version        int             `json:"definition_version"`
	IdempotencyKey string          `json:"idempotency_key"`
	Input          json.RawMessage `json:"input"`
	Result         json.RawMessage `json:"result,omitempty"`
	Status         string          `json:"status"`
	Attempt        int             `json:"attempt"`
	MaxAttempts    int             `json:"max_attempts"`
	NextRunAt      time.Time       `json:"next_run_at"`
	LeaseOwner     *string         `json:"lease_owner,omitempty"`
	LeaseExpiresAt *time.Time      `json:"lease_expires_at,omitempty"`
	ErrorClass     *string         `json:"error_class,omitempty"`
	Error          *string         `json:"error,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	FinishedAt     *time.Time      `json:"finished_at,omitempty"`
}

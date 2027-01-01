package brokerage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/resource"
)

// Service wires brokerage.
type Service struct {
	DB        *db.DB
	Resources *resource.Service
	// Changes runs provider_api acquisitions as changes (CAP-BRK-008).
	Changes *change.Service
	Now     func() time.Time
}

// Provision is how a provider_api offering acquires: an operation of a connection, run through
// the change pipeline. Params are fixed by the offering; RequestParams names the parameters a
// requester supplies (such as the new resource's name).
type Provision struct {
	ConnectionID  string         `json:"connection_id"`
	Operation     string         `json:"operation"`
	Params        map[string]any `json:"params"`
	RequestParams []string       `json:"request_params"`
}

// Register hooks provider_api requests to the outcome of their changes.
func (s *Service) Register() {
	if s.Changes != nil {
		s.Changes.OnTerminal = append(s.Changes.OnTerminal, s.onChangeTerminal)
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error       { return &Error{400, fmt.Sprintf(f, a...)} }
func notFound(what string) error         { return &Error{404, what + " not found"} }
func conflict(f string, a ...any) error  { return &Error{409, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error { return &Error{403, fmt.Sprintf(f, a...)} }

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	kind := "user"
	if strings.HasPrefix(actor, "service:") {
		kind = "service"
	}
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kind, Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}

var (
	categories = []string{"compute", "bare_metal", "gpu", "kubernetes", "database", "storage", "backup", "networking", "model", "inference"}
	sources    = []string{"internal", "provider_api", "customer_account", "contract", "marketplace"}
	units      = []string{"hour", "month", "gb_month", "mtok", "unit"}
	billing    = []string{"on_demand", "reserved", "committed", "spot", "flat", "free", "internal_chargeback"}
	priceSrc   = []string{"manual", "imported", "contract", "internal", "marketplace"}
	avail      = []string{"available", "limited", "waitlist", "unavailable"}
)

// ---- offerings (CAP-BRK-001..007) ----

const offeringCols = `id::text, name, category, provider_name, source, resource_id::text, regions, unit, price::float8, currency, billing_model, commitment_months,
	price_source, price_as_of, source_url, capacity_available::float8, availability, sla_percent::float8, benchmark_name, benchmark_score::float8, latency_ms::float8,
	residency, certifications, encryption_at_rest, customer_managed_keys, dedicated, uptime_90d::float8, incidents_90d, quotas, min_term_months,
	termination_notice_days, egress_per_gb::float8, export_formats, open_standards, restrictions, status, created_by, created_at, updated_at, provision`

func scanOffering(r pgx.Row) (*Offering, error) {
	var o Offering
	var quotas, prov []byte
	if err := r.Scan(&o.ID, &o.Name, &o.Category, &o.ProviderName, &o.Source, &o.ResourceID, &o.Regions, &o.Unit, &o.Price, &o.Currency, &o.BillingModel,
		&o.CommitmentMonths, &o.PriceSource, &o.PriceAsOf, &o.SourceURL, &o.CapacityAvailable, &o.Availability, &o.SLAPercent, &o.BenchmarkName,
		&o.BenchmarkScore, &o.LatencyMS, &o.Residency, &o.Certifications, &o.EncryptionAtRest, &o.CustomerManagedKeys, &o.Dedicated, &o.Uptime90d,
		&o.Incidents90d, &quotas, &o.MinTermMonths, &o.TerminationNoticeDays, &o.EgressPerGB, &o.ExportFormats, &o.OpenStandards, &o.Restrictions,
		&o.Status, &o.CreatedBy, &o.CreatedAt, &o.UpdatedAt, &prov); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(quotas, &o.Quotas)
	if len(prov) > 0 {
		_ = json.Unmarshal(prov, &o.Provision)
	}
	return &o, nil
}

func lower(xs []string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if x = strings.ToLower(strings.TrimSpace(x)); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func (o *Offering) normalize() error {
	o.Name = strings.TrimSpace(o.Name)
	if o.Name == "" || len(o.Name) > 120 || strings.TrimSpace(o.ProviderName) == "" {
		return bad("name (at most 120 characters) and provider_name are required")
	}
	if !slices.Contains(categories, o.Category) {
		return bad("category must be one of %s", strings.Join(categories, ", "))
	}
	if !slices.Contains(sources, o.Source) {
		return bad("source must be internal, provider_api, customer_account, contract or marketplace")
	}
	if !slices.Contains(units, o.Unit) {
		return bad("unit must be hour, month, gb_month, mtok or unit")
	}
	if o.BillingModel == "" {
		o.BillingModel = "on_demand"
		if o.Source == "internal" {
			o.BillingModel = "internal_chargeback"
		}
	}
	if !slices.Contains(billing, o.BillingModel) {
		return bad("billing_model must be one of %s", strings.Join(billing, ", "))
	}
	if o.PriceSource == "" {
		o.PriceSource = "manual"
		if o.Source == "internal" {
			o.PriceSource = "internal"
		}
	}
	if !slices.Contains(priceSrc, o.PriceSource) {
		return bad("price_source must be manual, imported, contract or internal")
	}
	if o.Availability == "" {
		o.Availability = "available"
	}
	if !slices.Contains(avail, o.Availability) {
		return bad("availability must be available, limited, waitlist or unavailable")
	}
	if o.Price < 0 || o.EgressPerGB < 0 || o.CommitmentMonths < 0 || o.MinTermMonths < 0 || o.TerminationNoticeDays < 0 {
		return bad("prices and terms cannot be negative")
	}
	if o.SLAPercent != nil && (*o.SLAPercent <= 0 || *o.SLAPercent > 100) {
		return bad("sla_percent must be in (0, 100]")
	}
	if o.Uptime90d != nil && (*o.Uptime90d < 0 || *o.Uptime90d > 100) {
		return bad("uptime_90d must be 0-100")
	}
	if o.Currency == "" {
		o.Currency = "EUR"
	}
	o.Currency = strings.ToUpper(o.Currency)
	if len(o.Currency) != 3 {
		return bad("currency must be a three-letter code")
	}
	if o.SourceURL != "" {
		if u, err := url.Parse(o.SourceURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return bad("source_url must be an http(s) URL")
		}
	}
	if o.Source != "provider_api" && o.Provision != nil {
		return bad("provision is only for provider_api offerings")
	}
	if o.Source == "internal" && o.ResourceID == nil {
		return bad("internal offerings name the onboarded resource (resource_id) they allocate")
	}
	if o.PriceAsOf.IsZero() {
		o.PriceAsOf = time.Now().UTC()
	}
	o.Regions, o.Residency, o.Certifications, o.ExportFormats = lower(o.Regions), lower(o.Residency), lower(o.Certifications), lower(o.ExportFormats)
	if o.Quotas == nil {
		o.Quotas = map[string]any{}
	}
	return nil
}

// PutOffering creates or replaces an offering by name.
func (s *Service) PutOffering(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, o Offering) (*Offering, error) {
	if err := o.normalize(); err != nil {
		return nil, err
	}
	if o.ResourceID != nil {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM resources WHERE id=$1)`, *o.ResourceID).Scan(&ok); err != nil || !ok {
			return nil, notFound("resource")
		}
	}
	var prov []byte
	if o.Provision != nil {
		if err := s.checkProvision(ctx, tx, o.Provision); err != nil {
			return nil, err
		}
		prov, _ = json.Marshal(o.Provision)
	}
	quotas, _ := json.Marshal(o.Quotas)
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO brk_offerings (id, tenant_id, cell_id, name, category, provider_name, source, resource_id, regions, unit, price, currency,
		billing_model, commitment_months, price_source, price_as_of, source_url, capacity_available, availability, sla_percent, benchmark_name, benchmark_score,
		latency_ms, residency, certifications, encryption_at_rest, customer_managed_keys, dedicated, uptime_90d, incidents_90d, quotas, min_term_months,
		termination_notice_days, egress_per_gb, export_formats, open_standards, restrictions, created_by, provision)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39)
		ON CONFLICT (tenant_id, name) DO UPDATE SET category=EXCLUDED.category, provider_name=EXCLUDED.provider_name, source=EXCLUDED.source,
		resource_id=EXCLUDED.resource_id, regions=EXCLUDED.regions, unit=EXCLUDED.unit, price=EXCLUDED.price, currency=EXCLUDED.currency,
		billing_model=EXCLUDED.billing_model, commitment_months=EXCLUDED.commitment_months, price_source=EXCLUDED.price_source, price_as_of=EXCLUDED.price_as_of,
		source_url=EXCLUDED.source_url, capacity_available=EXCLUDED.capacity_available, availability=EXCLUDED.availability, sla_percent=EXCLUDED.sla_percent,
		benchmark_name=EXCLUDED.benchmark_name, benchmark_score=EXCLUDED.benchmark_score, latency_ms=EXCLUDED.latency_ms, residency=EXCLUDED.residency,
		certifications=EXCLUDED.certifications, encryption_at_rest=EXCLUDED.encryption_at_rest, customer_managed_keys=EXCLUDED.customer_managed_keys,
		dedicated=EXCLUDED.dedicated, uptime_90d=EXCLUDED.uptime_90d, incidents_90d=EXCLUDED.incidents_90d, quotas=EXCLUDED.quotas,
		min_term_months=EXCLUDED.min_term_months, termination_notice_days=EXCLUDED.termination_notice_days, egress_per_gb=EXCLUDED.egress_per_gb,
		export_formats=EXCLUDED.export_formats, open_standards=EXCLUDED.open_standards, restrictions=EXCLUDED.restrictions, provision=EXCLUDED.provision, status='active', updated_at=now()
		RETURNING id::text`,
		ids.New(), tenantID, cellID, o.Name, o.Category, o.ProviderName, o.Source, o.ResourceID, o.Regions, o.Unit, o.Price, o.Currency, o.BillingModel,
		o.CommitmentMonths, o.PriceSource, o.PriceAsOf, o.SourceURL, o.CapacityAvailable, o.Availability, o.SLAPercent, o.BenchmarkName, o.BenchmarkScore,
		o.LatencyMS, o.Residency, o.Certifications, o.EncryptionAtRest, o.CustomerManagedKeys, o.Dedicated, o.Uptime90d, o.Incidents90d, quotas,
		o.MinTermMonths, o.TerminationNoticeDays, o.EgressPerGB, o.ExportFormats, o.OpenStandards, o.Restrictions, actor, prov).Scan(&id); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.offering.saved", "brk_offering:"+id, map[string]any{"name": o.Name, "category": o.Category,
		"source": o.Source, "price": o.Price, "currency": o.Currency, "unit": o.Unit, "price_source": o.PriceSource}); err != nil {
		return nil, err
	}
	return s.Offering(ctx, tx, id)
}

// Import saves many offerings (a price list export) in one transaction.
func (s *Service) Import(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, list []Offering) (int, error) {
	if len(list) == 0 || len(list) > 1000 {
		return 0, bad("import 1-1000 offerings")
	}
	for i, o := range list {
		if o.PriceSource == "" {
			o.PriceSource = "imported"
		}
		if _, err := s.PutOffering(ctx, tx, tenantID, cellID, actor, o); err != nil {
			return 0, bad("offering %d (%s): %v", i+1, o.Name, err)
		}
	}
	return len(list), nil
}

// Offering loads one offering.
func (s *Service) Offering(ctx context.Context, tx pgx.Tx, id string) (*Offering, error) {
	if !ids.Valid(id) {
		return nil, notFound("offering")
	}
	o, err := scanOffering(tx.QueryRow(ctx, `SELECT `+offeringCols+` FROM brk_offerings WHERE id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("offering")
	}
	return o, err
}

// Offerings lists offerings.
func (s *Service) Offerings(ctx context.Context, tx pgx.Tx, category string, includeRetired bool) ([]Offering, error) {
	rows, err := tx.Query(ctx, `SELECT `+offeringCols+` FROM brk_offerings WHERE ($1='' OR category=$1) AND ($2 OR status='active') ORDER BY category, name`, category, includeRetired)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Offering, error) {
		o, err := scanOffering(r)
		return *o, err
	})
}

// RetireOffering removes an offering from comparisons and new requests.
func (s *Service) RetireOffering(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Offering, error) {
	if _, err := s.Offering(ctx, tx, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE brk_offerings SET status='retired', updated_at=now() WHERE id=$1`, id); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.offering.retired", "brk_offering:"+id, nil); err != nil {
		return nil, err
	}
	return s.Offering(ctx, tx, id)
}

// Settings are the organization's brokerage settings.
type Settings struct {
	SecondApprovalOver float64 `json:"second_approval_over"`
	StalePriceDays     int     `json:"stale_price_days"`
}

// GetSettings returns the settings or the defaults.
func (s *Service) GetSettings(ctx context.Context, tx pgx.Tx) (*Settings, error) {
	st := &Settings{SecondApprovalOver: 1000, StalePriceDays: 30}
	err := tx.QueryRow(ctx, `SELECT second_approval_over::float8, stale_price_days FROM brk_settings`).Scan(&st.SecondApprovalOver, &st.StalePriceDays)
	if err == pgx.ErrNoRows {
		return st, nil
	}
	return st, err
}

// PutSettings stores the settings.
func (s *Service) PutSettings(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Settings) (*Settings, error) {
	if in.SecondApprovalOver < 0 || in.StalePriceDays < 1 || in.StalePriceDays > 365 {
		return nil, bad("second_approval_over must be >= 0 and stale_price_days 1-365")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO brk_settings (tenant_id, cell_id, second_approval_over, stale_price_days, updated_by) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (tenant_id) DO UPDATE SET second_approval_over=EXCLUDED.second_approval_over, stale_price_days=EXCLUDED.stale_price_days,
		updated_by=EXCLUDED.updated_by, updated_at=now()`, tenantID, cellID, in.SecondApprovalOver, in.StalePriceDays, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.settings.updated", "brk_settings", map[string]any{"second_approval_over": in.SecondApprovalOver,
		"stale_price_days": in.StalePriceDays}); err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, tx)
}

// Compare runs a comparison over the catalog.
func (s *Service) Compare(ctx context.Context, tx pgx.Tx, req Requirements) (*Comparison, error) {
	if req.Category != "" && !slices.Contains(categories, req.Category) {
		return nil, bad("category must be one of %s", strings.Join(categories, ", "))
	}
	list, err := s.Offerings(ctx, tx, req.Category, false)
	if err != nil {
		return nil, err
	}
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	return Compare(list, req, s.now(), st.StalePriceDays), nil
}

// ---- acquisition (CAP-BRK-009..011) ----

// Request is an acquisition request.
type Request struct {
	ID                string         `json:"id"`
	OfferingID        string         `json:"offering_id"`
	Offering          string         `json:"offering"`
	Provider          string         `json:"provider"`
	ProjectID         *string        `json:"project_id,omitempty"`
	Quantity          float64        `json:"quantity"`
	Justification     string         `json:"justification"`
	Method            string         `json:"method"`
	Status            string         `json:"status"`
	EstimatedMonthly  float64        `json:"estimated_monthly"`
	Currency          string         `json:"currency"`
	RequiredApprovals int            `json:"required_approvals"`
	Approvals         []Approval     `json:"approvals"`
	AllocationID      *string        `json:"allocation_id,omitempty"`
	AllocationStatus  *string        `json:"allocation_status,omitempty"`
	AccountReference  string         `json:"account_reference"`
	PONumber          string         `json:"po_number"`
	VendorReference   string         `json:"vendor_reference"`
	ExternalReference string         `json:"external_reference"`
	ResourceID        *string        `json:"resource_id,omitempty"`
	ChangeID          *string        `json:"change_id,omitempty"`
	Params            map[string]any `json:"params,omitempty"`
	Evidence          string         `json:"evidence"`
	RequestedBy       string         `json:"requested_by"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
	// Truthful labeling: AETHERION never buys anything itself; provider_api requests provision
	// through a connection's API after approval, and say so.
	Automatic   bool      `json:"automatic"`
	WhoActs     string    `json:"who_acts"`
	WhatHappens string    `json:"what_happens"`
	History     []History `json:"history"`
}

// Approval is one decision.
type Approval struct {
	Approver  string    `json:"approver"`
	Decision  string    `json:"decision"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

// History is one status change.
type History struct {
	Actor     string    `json:"actor"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

// label explains, in plain words, who does what next.
func label(method, status string) (who, what string) {
	switch method {
	case "provider_api":
		switch status {
		case "submitted":
			return "approvers", "Waiting for approval. After approval, AETHERION creates a change that provisions this through the provider's API on the offering's connection; the change pipeline applies its own policy and approvals and verifies the result. Whatever the provider bills goes to the account behind that connection."
		case "provisioning":
			return "the change pipeline", "Approved. A change is provisioning the resource through the provider's API; follow the change for its approvals and progress."
		case "fulfilled":
			return "nobody", "Provisioned through the provider's API by a change that succeeded and was verified."
		case "failed":
			return "you", "The provisioning change did not succeed; see the change for what happened. Nothing is recorded as acquired."
		}
	case "internal_allocation":
		return "the resource's owner", "This asks for an allocation of an internal resource. The resource's owner (someone other than you) approves or rejects it in the resource catalog; nothing is bought."
	case "customer_account":
		switch status {
		case "submitted":
			return "approvers", "Waiting for approval. After approval, someone on your team creates the resource in your own provider account; AETHERION does not create it or buy it."
		case "approved", "awaiting_fulfilment":
			return "your team", "Approved. Create the resource in your own provider account, then record the account reference, the provider's resource reference and evidence here. AETHERION has not bought anything."
		case "fulfilled":
			return "nobody", "Your team reported creating the resource in your own account, with the evidence recorded here."
		}
	case "contract":
		switch status {
		case "submitted":
			return "approvers", "Waiting for approval of a contracted service. After approval, your procurement team places the order with the vendor; AETHERION does not place orders."
		case "approved":
			return "your procurement team", "Approved. Your procurement team places the order with the vendor and records the purchase order and vendor reference here."
		case "ordered":
			return "the vendor and your team", "Your procurement team recorded a purchase order. When the vendor delivers, record the evidence here."
		case "fulfilled":
			return "nobody", "Delivery was recorded by your team, with evidence."
		}
	}
	switch status {
	case "rejected":
		return "nobody", "Rejected; nothing will be acquired."
	case "cancelled":
		return "nobody", "Cancelled; nothing will be acquired."
	}
	return "", ""
}

const requestSelect = `SELECT r.id::text, r.offering_id::text, o.name, o.provider_name, r.project_id::text, r.quantity::float8, r.justification, r.method, r.status,
	r.estimated_monthly::float8, r.currency, r.required_approvals, r.allocation_id::text, ra.status, r.account_reference, r.po_number, r.vendor_reference,
	r.external_reference, r.resource_id::text, r.change_id::text, r.params, r.evidence, r.requested_by, r.created_at, r.updated_at
	FROM brk_requests r JOIN brk_offerings o ON o.id=r.offering_id LEFT JOIN resource_allocations ra ON ra.id=r.allocation_id`

func scanRequest(r pgx.Row) (*Request, error) {
	var q Request
	var params []byte
	if err := r.Scan(&q.ID, &q.OfferingID, &q.Offering, &q.Provider, &q.ProjectID, &q.Quantity, &q.Justification, &q.Method, &q.Status, &q.EstimatedMonthly,
		&q.Currency, &q.RequiredApprovals, &q.AllocationID, &q.AllocationStatus, &q.AccountReference, &q.PONumber, &q.VendorReference, &q.ExternalReference,
		&q.ResourceID, &q.ChangeID, &params, &q.Evidence, &q.RequestedBy, &q.CreatedAt, &q.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(params, &q.Params)
	q.Automatic = q.Method == "provider_api"
	q.WhoActs, q.WhatHappens = label(q.Method, q.Status)
	return &q, nil
}

// GetRequest loads a request with approvals and history.
func (s *Service) GetRequest(ctx context.Context, tx pgx.Tx, id string) (*Request, error) {
	if !ids.Valid(id) {
		return nil, notFound("request")
	}
	q, err := scanRequest(tx.QueryRow(ctx, requestSelect+` WHERE r.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("request")
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT approver, decision, note, created_at FROM brk_approvals WHERE request_id=$1 ORDER BY created_at`, id)
	if err != nil {
		return nil, err
	}
	if q.Approvals, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Approval, error) {
		var a Approval
		return a, r.Scan(&a.Approver, &a.Decision, &a.Note, &a.CreatedAt)
	}); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT actor, from_status, to_status, note, created_at FROM brk_history WHERE request_id=$1 ORDER BY created_at, id`, id)
	if err != nil {
		return nil, err
	}
	q.History, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (History, error) {
		var h History
		return h, r.Scan(&h.Actor, &h.From, &h.To, &h.Note, &h.CreatedAt)
	})
	return q, err
}

// Requests lists requests, newest first.
func (s *Service) Requests(ctx context.Context, tx pgx.Tx, status string, before string) ([]Request, error) {
	rows, err := tx.Query(ctx, requestSelect+` WHERE ($1='' OR r.status=$1) AND ($2='' OR (r.created_at,r.id) < (SELECT created_at,id FROM brk_requests WHERE id=nullif($2,'')::uuid)) ORDER BY r.created_at DESC, r.id DESC LIMIT 500`, status, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Request, error) {
		q, err := scanRequest(r)
		return *q, err
	})
}

func (s *Service) transition(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, from, to, note string) error {
	if _, err := tx.Exec(ctx, `UPDATE brk_requests SET status=$2, updated_at=now() WHERE id=$1`, id, to); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO brk_history (id, tenant_id, cell_id, request_id, actor, from_status, to_status, note) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		ids.New(), tenantID, cellID, id, actor, from, to, note); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.request."+to, "brk_request:"+id, map[string]any{"from": from, "note": note})
}

// RequestInput asks to acquire an offering.
type RequestInput struct {
	OfferingID    string  `json:"offering_id"`
	ProjectID     string  `json:"project_id"`
	Quantity      float64 `json:"quantity"`
	HoursPerMonth float64 `json:"hours_per_month"`
	Justification string  `json:"justification"`
	// Params are the requester's values for a provider_api offering's request_params.
	Params map[string]any `json:"params"`
}

// CreateRequest records an acquisition request. Internal offerings become resource
// allocation requests (approved by the resource's owner). Customer-account and contracted
// offerings go through approvals (two above the threshold), then people act and record what
// they did. Provider-API purchasing is refused: no provider in this installation buys
// resources, and the platform will not pretend otherwise.
func (s *Service) CreateRequest(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, in RequestInput) (*Request, error) {
	o, err := s.Offering(ctx, tx, in.OfferingID)
	if err != nil {
		return nil, err
	}
	if o.Status != "active" {
		return nil, conflict("offering is retired")
	}
	if strings.TrimSpace(in.Justification) == "" || len(in.Justification) > 2000 {
		return nil, bad("justification is required (at most 2000 characters)")
	}
	if in.Quantity <= 0 {
		in.Quantity = 1
	}
	if o.CapacityAvailable != nil && in.Quantity > *o.CapacityAvailable {
		return nil, conflict("only %g available", *o.CapacityAvailable)
	}
	if o.Availability == "unavailable" {
		return nil, conflict("offering is currently unavailable")
	}
	var method, status string
	params := map[string]any{}
	switch o.Source {
	case "provider_api":
		if o.Provision == nil || s.Changes == nil {
			return nil, &Error{409, "acquisition through the provider's API is not available in this installation for this offering: it names no connection and operation " +
				"that provision it (provision). Add one, or record the offering as customer_account (your team creates it in your own account) or contract (procurement orders it)."}
		}
		if params, err = requestParams(o.Provision, in.Params); err != nil {
			return nil, err
		}
		method, status = "provider_api", "submitted"
	case "internal":
		method, status = "internal_allocation", "allocation_requested"
		if in.ProjectID == "" {
			return nil, bad("project_id is required for internal resources")
		}
	case "customer_account":
		method, status = "customer_account", "submitted"
	case "contract":
		method, status = "contract", "submitted"
	}
	var project *string
	if in.ProjectID != "" {
		if !ids.Valid(in.ProjectID) {
			return nil, bad("project_id is not an id")
		}
		project = &in.ProjectID
	}
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	monthly := MonthlyCost(*o, in.Quantity, in.HoursPerMonth)
	required := 1
	if method != "internal_allocation" && monthly > st.SecondApprovalOver {
		required = 2
	}
	id := ids.New()
	var allocID *string
	if method == "internal_allocation" {
		if s.Resources == nil {
			return nil, fmt.Errorf("resource service is not configured")
		}
		a, err := s.Resources.RequestAllocation(ctx, tx, tenantID, cellID, userID, actor, *o.ResourceID, resource.AllocationRequest{ProjectID: in.ProjectID,
			Purpose: "brokerage request " + id + ": " + in.Justification}, "")
		if err != nil {
			return nil, err
		}
		allocID = &a.ID
		required = 0
	}
	if method != "provider_api" && len(in.Params) > 0 {
		return nil, bad("params are only for provider_api offerings")
	}
	if method == "provider_api" && in.Quantity != 1 {
		return nil, bad("provider_api requests provision one resource at a time")
	}
	paramsJSON, _ := json.Marshal(params)
	var uid *string
	if ids.Valid(userID) {
		uid = &userID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO brk_requests (id, tenant_id, cell_id, offering_id, project_id, quantity, justification, method, status, estimated_monthly,
		currency, required_approvals, allocation_id, requested_by, params, requester_user_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, id, tenantID, cellID, o.ID, project,
		in.Quantity, strings.TrimSpace(in.Justification), method, status, monthly, o.Currency, required, allocID, actor, paramsJSON, uid); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO brk_history (id, tenant_id, cell_id, request_id, actor, from_status, to_status, note) VALUES ($1,$2,$3,$4,$5,'',$6,'created')`,
		ids.New(), tenantID, cellID, id, actor, status); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.request.created", "brk_request:"+id, map[string]any{"offering": o.Name, "method": method,
		"quantity": in.Quantity, "estimated_monthly": monthly, "currency": o.Currency, "required_approvals": required}); err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, tx, id)
}

// Decide records an approval or rejection; the requester cannot decide, and each approver
// decides once. Enough approvals move the request on.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, approve bool, note string) (*Request, error) {
	q, err := s.GetRequest(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if q.Method == "internal_allocation" {
		return nil, conflict("internal allocations are approved by the resource's owner in the resource catalog")
	}
	if q.Status != "submitted" {
		return nil, conflict("request is %s, not awaiting approval", q.Status)
	}
	if q.RequestedBy == actor {
		return nil, forbidden("a request must be approved by someone other than its requester")
	}
	dec := "reject"
	if approve {
		dec = "approve"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO brk_approvals (id, tenant_id, cell_id, request_id, approver, decision, note) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		ids.New(), tenantID, cellID, id, actor, dec, note); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("you already decided this request")
		}
		return nil, err
	}
	if !approve {
		if err := s.transition(ctx, tx, tenantID, cellID, actor, id, q.Status, "rejected", note); err != nil {
			return nil, err
		}
		return s.GetRequest(ctx, tx, id)
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM brk_approvals WHERE request_id=$1 AND decision='approve'`, id).Scan(&n); err != nil {
		return nil, err
	}
	if n >= q.RequiredApprovals {
		next := "approved"
		if q.Method == "customer_account" {
			next = "awaiting_fulfilment"
		}
		if err := s.transition(ctx, tx, tenantID, cellID, actor, id, q.Status, next, fmt.Sprintf("%d of %d approvals", n, q.RequiredApprovals)); err != nil {
			return nil, err
		}
		if q.Method == "provider_api" {
			q.Status = next
			if err := s.provision(ctx, tx, tenantID, cellID, actor, q); err != nil {
				return nil, err
			}
		}
	} else if err := s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.request.approval_recorded", "brk_request:"+id, map[string]any{"approvals": n, "required": q.RequiredApprovals}); err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, tx, id)
}

// Order records that procurement placed the order (contracted services).
func (s *Service) Order(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, po, vendorRef string) (*Request, error) {
	q, err := s.GetRequest(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if q.Method != "contract" || q.Status != "approved" {
		return nil, conflict("only approved contract requests can be ordered (this one is %s, %s)", q.Method, q.Status)
	}
	if strings.TrimSpace(po) == "" || strings.TrimSpace(vendorRef) == "" {
		return nil, bad("po_number and vendor_reference are required: they record what your procurement team did")
	}
	if _, err := tx.Exec(ctx, `UPDATE brk_requests SET po_number=$2, vendor_reference=$3 WHERE id=$1`, id, po, vendorRef); err != nil {
		return nil, err
	}
	if err := s.transition(ctx, tx, tenantID, cellID, actor, id, q.Status, "ordered", "PO "+po); err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, tx, id)
}

// FulfilInput records what people did.
type FulfilInput struct {
	AccountReference  string `json:"account_reference"`
	ExternalReference string `json:"external_reference"`
	ResourceID        string `json:"resource_id"`
	Evidence          string `json:"evidence"`
}

// Fulfil records that the resource exists, with evidence from the people who acquired it.
func (s *Service) Fulfil(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in FulfilInput) (*Request, error) {
	q, err := s.GetRequest(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	ok := (q.Method == "customer_account" && q.Status == "awaiting_fulfilment") || (q.Method == "contract" && q.Status == "ordered")
	if !ok {
		return nil, conflict("request is %s; it cannot be fulfilled now", q.Status)
	}
	if strings.TrimSpace(in.Evidence) == "" || strings.TrimSpace(in.ExternalReference) == "" {
		return nil, bad("external_reference and evidence are required")
	}
	if q.Method == "customer_account" && strings.TrimSpace(in.AccountReference) == "" {
		return nil, bad("account_reference (your account the resource lives in) is required")
	}
	var res *string
	if in.ResourceID != "" {
		var exists bool
		if !ids.Valid(in.ResourceID) || tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM resources WHERE id=$1)`, in.ResourceID).Scan(&exists) != nil || !exists {
			return nil, notFound("resource")
		}
		res = &in.ResourceID
	}
	if _, err := tx.Exec(ctx, `UPDATE brk_requests SET account_reference=$2, external_reference=$3, resource_id=$4, evidence=$5 WHERE id=$1`, id,
		in.AccountReference, in.ExternalReference, res, in.Evidence); err != nil {
		return nil, err
	}
	if err := s.transition(ctx, tx, tenantID, cellID, actor, id, q.Status, "fulfilled", in.ExternalReference); err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, tx, id)
}

// Cancel withdraws a request that is not finished.
func (s *Service) Cancel(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason string) (*Request, error) {
	q, err := s.GetRequest(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if slices.Contains([]string{"fulfilled", "rejected", "cancelled", "failed"}, q.Status) {
		return nil, conflict("request is already %s", q.Status)
	}
	if q.Status == "provisioning" {
		return nil, conflict("a change is provisioning this request; cancel the change instead")
	}
	if q.Method == "internal_allocation" {
		return nil, conflict("cancel internal allocations in the resource catalog")
	}
	if err := s.transition(ctx, tx, tenantID, cellID, actor, id, q.Status, "cancelled", reason); err != nil {
		return nil, err
	}
	return s.GetRequest(ctx, tx, id)
}

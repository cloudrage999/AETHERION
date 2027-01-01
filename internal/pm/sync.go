package pm

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// ---- Connectors (CAP-PMC-007/008/010/011, CAP-INT-103/104) ----

// Connector sends work items, changes and incidents to an external tool, and for ticketing tools
// accepts signed inbound updates. Secrets are references, resolved only when signing.
type Connector struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Kind             string     `json:"kind"`
	URL              string     `json:"url"`
	HasSecret        bool       `json:"has_secret"`
	HasInbound       bool       `json:"accepts_inbound"`
	Topics           []string   `json:"topics"`
	Enabled          bool       `json:"enabled"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	LastDeliveryAt   *time.Time `json:"last_delivery_at,omitempty"`
	LastError        *string    `json:"last_error,omitempty"`
	Pending          int        `json:"pending"`
	Dead             int        `json:"dead"`
	secretRef        *string
	inboundSecretRef *string
}

// ConnectorInput creates or updates a connector.
type ConnectorInput struct {
	Name             string    `json:"name"`
	Kind             string    `json:"kind"`
	URL              string    `json:"url"`
	SecretRef        *string   `json:"secret_ref"`
	InboundSecretRef *string   `json:"inbound_secret_ref"`
	Topics           *[]string `json:"topics"`
	Enabled          *bool     `json:"enabled"`
}

var (
	connectorKinds = []string{"jira", "servicenow", "generic", "slack", "teams", "mattermost", "pagerduty", "opsgenie"}
	topics         = []string{"item", "change", "incident"}
	inboundKinds   = []string{"jira", "servicenow", "generic"}
)

// ValidateURL refuses non-HTTP(S) targets and, unless allowPrivate, loopback, private and
// link-local addresses, so a connector cannot be pointed at internal services.
func ValidateURL(raw string, allowPrivate bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return bad("url must be an http(s) URL without credentials")
	}
	if allowPrivate {
		return nil
	}
	host := u.Hostname()
	ips, err := net.LookupIP(host)
	if err != nil {
		return bad("cannot resolve %s", host)
	}
	for _, ip := range ips {
		if netguard.IsPrivate(ip) {
			return bad("url resolves to a private address; set AETHER_PM_ALLOW_PRIVATE_URLS for on-premises tools")
		}
	}
	return nil
}

const connectorSelect = `SELECT c.id::text, c.name, c.kind, c.url, c.secret_ref, c.inbound_secret_ref, c.topics, c.enabled, c.created_by, c.created_at,
	c.last_delivery_at, c.last_error, (SELECT count(*) FROM pm_outbox o WHERE o.connector_id=c.id AND o.status='pending'),
	(SELECT count(*) FROM pm_outbox o WHERE o.connector_id=c.id AND o.status='dead') FROM pm_connectors c`

func scanConnector(r pgx.Row) (*Connector, error) {
	var c Connector
	if err := r.Scan(&c.ID, &c.Name, &c.Kind, &c.URL, &c.secretRef, &c.inboundSecretRef, &c.Topics, &c.Enabled, &c.CreatedBy, &c.CreatedAt,
		&c.LastDeliveryAt, &c.LastError, &c.Pending, &c.Dead); err != nil {
		return nil, err
	}
	c.HasSecret, c.HasInbound = c.secretRef != nil, c.inboundSecretRef != nil
	return &c, nil
}

// AllowPrivateURLs lets connectors target private addresses (on-premises tools).
var AllowPrivateURLs = false

var publicHTTP, privateHTTP = netguard.PublicOnly().Client(15 * time.Second), (&netguard.Policy{}).Client(15 * time.Second)

// deliveryClient checks the address again when it connects: the name may resolve elsewhere
// than when the connector was created, or the receiver may redirect.
func deliveryClient() *http.Client {
	if AllowPrivateURLs {
		return privateHTTP
	}
	return publicHTTP
}

// CreateConnector registers a connector.
func (s *Service) CreateConnector(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ConnectorInput) (*Connector, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, bad("name is required")
	}
	if !slices.Contains(connectorKinds, in.Kind) {
		return nil, bad("kind must be one of %s", strings.Join(connectorKinds, ", "))
	}
	if err := ValidateURL(in.URL, AllowPrivateURLs); err != nil {
		return nil, err
	}
	tps := []string{"item"}
	if in.Topics != nil {
		tps = *in.Topics
	}
	for _, t := range tps {
		if !slices.Contains(topics, t) {
			return nil, bad("topics must be among %s", strings.Join(topics, ", "))
		}
	}
	if (in.Kind == "pagerduty" || in.Kind == "opsgenie") && nz(in.SecretRef) == nil {
		return nil, bad("%s needs secret_ref holding the routing or API key", in.Kind)
	}
	if nz(in.InboundSecretRef) != nil && !slices.Contains(inboundKinds, in.Kind) {
		return nil, bad("only %s connectors accept inbound updates", strings.Join(inboundKinds, ", "))
	}
	for _, ref := range []*string{nz(in.SecretRef), nz(in.InboundSecretRef)} {
		if ref != nil && s.Secrets != nil {
			if _, err := s.Secrets.Resolve(ctx, tenantID, *ref); err != nil {
				return nil, bad("secret reference cannot be resolved")
			}
		}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO pm_connectors (id, tenant_id, cell_id, name, kind, url, secret_ref, inbound_secret_ref, topics, enabled, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, tenantID, cellID, in.Name, in.Kind, in.URL, nz(in.SecretRef), nz(in.InboundSecretRef), tps, enabled, actor); err != nil {
		if strings.Contains(err.Error(), "pm_connectors_tenant_id_name_key") {
			return nil, conflict("a connector with this name exists")
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.connector.created", "connector:"+id, map[string]any{"kind": in.Kind, "topics": tps,
		"host": hostOf(in.URL), "inbound": nz(in.InboundSecretRef) != nil}); err != nil {
		return nil, err
	}
	return s.Connector(ctx, tx, id)
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

// Connector loads one connector.
func (s *Service) Connector(ctx context.Context, tx pgx.Tx, id string) (*Connector, error) {
	if !ids.Valid(id) {
		return nil, notFound("connector")
	}
	c, err := scanConnector(tx.QueryRow(ctx, connectorSelect+` WHERE c.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("connector")
	}
	return c, err
}

// Connectors lists connectors with delivery backlog.
func (s *Service) Connectors(ctx context.Context, tx pgx.Tx) ([]Connector, error) {
	rows, err := tx.Query(ctx, connectorSelect+` ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Connector
	for rows.Next() {
		c, err := scanConnector(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// SetConnectorEnabled pauses or resumes a connector.
func (s *Service) SetConnectorEnabled(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, enabled bool) (*Connector, error) {
	if _, err := s.Connector(ctx, tx, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE pm_connectors SET enabled=$2 WHERE id=$1`, id, enabled); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.connector.updated", "connector:"+id, map[string]any{"enabled": enabled}); err != nil {
		return nil, err
	}
	return s.Connector(ctx, tx, id)
}

// Deliveries lists a connector's outbox, newest first.
func (s *Service) Deliveries(ctx context.Context, tx pgx.Tx, id string, before string) ([]map[string]any, error) {
	if _, err := s.Connector(ctx, tx, id); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, topic, dedup_key, status, attempts, last_status, last_error, created_at, delivered_at FROM pm_outbox
		WHERE connector_id=$1 AND ($2='' OR (created_at,id) < (SELECT created_at,id FROM pm_outbox WHERE id=nullif($2,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, id, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var oid, topic, key, status string
		var attempts int
		var code *int
		var lastErr *string
		var created time.Time
		var delivered *time.Time
		if err := rows.Scan(&oid, &topic, &key, &status, &attempts, &code, &lastErr, &created, &delivered); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": oid, "topic": topic, "key": key, "status": status, "attempts": attempts, "last_status": code,
			"last_error": lastErr, "created_at": created, "delivered_at": delivered})
	}
	return out, rows.Err()
}

// RetryDead requeues a connector's dead deliveries.
func (s *Service) RetryDead(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (int, error) {
	if _, err := s.Connector(ctx, tx, id); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE pm_outbox SET status='pending', attempts=0, next_at=now() WHERE connector_id=$1 AND status='dead'`, id)
	if err != nil {
		return 0, err
	}
	n := int(tag.RowsAffected())
	return n, s.audit(ctx, tx, tenantID, cellID, actor, "pm.connector.retried", "connector:"+id, map[string]any{"requeued": n})
}

// Message is the neutral form of something to send; each connector kind renders it.
type Message struct {
	Topic    string         `json:"topic"`
	Event    string         `json:"event"`
	Key      string         `json:"key"`
	Title    string         `json:"title"`
	Status   string         `json:"status"`
	Severity string         `json:"severity,omitempty"`
	URL      string         `json:"url,omitempty"`
	Actor    string         `json:"actor,omitempty"`
	Fields   map[string]any `json:"fields,omitempty"`
	At       time.Time      `json:"at"`
}

// render shapes a message for a connector kind.
func render(kind string, m Message, secret string) (map[string]any, error) {
	text := fmt.Sprintf("[%s] %s %s: %s (%s)", strings.ToUpper(m.Topic), m.Key, m.Event, m.Title, m.Status)
	switch kind {
	case "slack", "mattermost":
		return map[string]any{"text": text}, nil
	case "teams":
		return map[string]any{"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": m.Key + " " + m.Event, "text": text}, nil
	case "pagerduty":
		action := "trigger"
		switch m.Status {
		case "acknowledged":
			action = "acknowledge"
		case "resolved", "closed", "done", "cancelled", "succeeded":
			action = "resolve"
		}
		sev := map[string]string{"sev1": "critical", "sev2": "error", "sev3": "warning", "sev4": "info"}[m.Severity]
		if sev == "" {
			sev = "info"
		}
		return map[string]any{"routing_key": secret, "event_action": action, "dedup_key": "aetherion-" + m.Key,
			"payload": map[string]any{"summary": text, "source": "aetherion", "severity": sev, "custom_details": m.Fields}}, nil
	case "opsgenie":
		return map[string]any{"message": truncate(text, 130), "alias": "aetherion-" + m.Key, "description": m.Title, "priority": map[string]string{"sev1": "P1", "sev2": "P2", "sev3": "P3", "sev4": "P4"}[m.Severity],
			"details": map[string]any{"status": m.Status, "topic": m.Topic}}, nil
	case "jira":
		// Jira Automation "incoming webhook" body: issue fields keyed for a create-or-update rule.
		return map[string]any{"aetherion": m, "issue": map[string]any{"key": m.Key, "fields": map[string]any{"summary": m.Title, "status": m.Status, "labels": []string{"aetherion", m.Topic}}}}, nil
	case "servicenow":
		return map[string]any{"correlation_id": "aetherion-" + m.Key, "short_description": m.Title, "state": m.Status, "category": m.Topic, "u_source": "aetherion", "u_event": m.Event, "u_fields": m.Fields}, nil
	}
	return map[string]any{"source": "aetherion", "message": m}, nil
}

func (s *Service) enqueue(ctx context.Context, tx pgx.Tx, tenantID, cellID, topic, dedup string, m Message) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM pm_connectors WHERE enabled AND $1 = ANY(topics)`, topic)
	if err != nil {
		return err
	}
	cids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, cid := range cids {
		if _, err := tx.Exec(ctx, `INSERT INTO pm_outbox (id, tenant_id, cell_id, connector_id, topic, dedup_key, payload) VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (connector_id, dedup_key) DO NOTHING`, ids.New(), tenantID, cellID, cid, topic, dedup, m); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) enqueueItem(ctx context.Context, tx pgx.Tx, tenantID, cellID, event string, x *Item, actor string) error {
	if strings.HasPrefix(actor, "connector:") {
		return nil // never echo an inbound update back to the tools
	}
	m := Message{Topic: "item", Event: event, Key: x.Key, Title: x.Title, Status: x.Status, Actor: actor, At: x.UpdatedAt,
		Fields: map[string]any{"type": x.Type, "priority": x.Priority, "labels": x.Labels, "ext_key": x.ExtKey}}
	return s.enqueue(ctx, tx, tenantID, cellID, "item", "item:"+x.ID+":"+x.UpdatedAt.Format(time.RFC3339Nano), m)
}

// Register subscribes to change and incident events so connectors receive them (CAP-PMC-010/011).
func (s *Service) Register(d *events.Dispatcher) {
	d.Subscribe("pm-sync-change", "change.status_changed", s.onEvent)
	d.Subscribe("pm-sync-incident", "incident.", s.onEvent)
}

func (s *Service) onEvent(ctx context.Context, e events.Event) error {
	var p map[string]any
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		return nil
	}
	return s.DB.InTenant(ctx, e.TenantID, func(tx pgx.Tx) error {
		switch {
		case strings.HasPrefix(e.Type, "change."):
			id, _ := p["change_id"].(string)
			if !ids.Valid(id) {
				return nil
			}
			var title, op, risk string
			if err := tx.QueryRow(ctx, `SELECT title, operation, COALESCE(risk_level,'') FROM change_requests WHERE id=$1`, id).Scan(&title, &op, &risk); err != nil {
				return nil
			}
			to, _ := p["to"].(string)
			m := Message{Topic: "change", Event: "status_changed", Key: "CHG-" + id[len(id)-8:], Title: title, Status: to, At: e.OccurredAt,
				Fields: map[string]any{"change_id": id, "operation": op, "risk": risk, "from": p["from"]}}
			return s.enqueue(ctx, tx, e.TenantID, e.CellID, "change", "event:"+e.ID, m)
		case strings.HasPrefix(e.Type, "incident."):
			id, _ := p["incident_id"].(string)
			if !ids.Valid(id) {
				return nil
			}
			var num int
			var title, sev, status string
			if err := tx.QueryRow(ctx, `SELECT number, title, severity, status FROM incidents WHERE id=$1`, id).Scan(&num, &title, &sev, &status); err != nil {
				return nil
			}
			ev := strings.TrimPrefix(e.Type, "incident.")
			if to, ok := p["to"].(string); ok {
				status = to
			}
			m := Message{Topic: "incident", Event: ev, Key: "INC-" + strconv.Itoa(num), Title: title, Status: status, Severity: sev, At: e.OccurredAt,
				Fields: map[string]any{"incident_id": id, "impact": p["impact"]}}
			return s.enqueue(ctx, tx, e.TenantID, e.CellID, "incident", "event:"+e.ID, m)
		}
		return nil
	})
}

// ---- Delivery ----

func sign(secret string, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Deliver sends due outbox rows for every tenant; failures back off exponentially and a row
// goes dead after 8 attempts. Returns how many were delivered.
func (s *Service) Deliver(ctx context.Context, batch int) (int, error) {
	type due struct {
		id, tenant, cell, connector, kind, url string
		secretRef                              *string
		payload                                []byte
		attempts                               int
	}
	var list []due
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT o.id::text, o.tenant_id::text, o.cell_id, o.connector_id::text, c.kind, c.url, c.secret_ref, o.payload, o.attempts
			FROM pm_outbox o JOIN pm_connectors c ON c.id=o.connector_id WHERE o.status='pending' AND o.next_at <= $1 AND c.enabled
			ORDER BY o.created_at LIMIT $2 FOR UPDATE OF o SKIP LOCKED`, s.now(), batch)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (due, error) {
			var d due
			return d, r.Scan(&d.id, &d.tenant, &d.cell, &d.connector, &d.kind, &d.url, &d.secretRef, &d.payload, &d.attempts)
		})
		if err != nil {
			return err
		}
		// Claim them by pushing next_at out, so concurrent deliverers do not double-send.
		for _, d := range list {
			if _, err := tx.Exec(ctx, `UPDATE pm_outbox SET next_at=$2 WHERE id=$1`, d.id, s.now().Add(2*time.Minute)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return 0, err
	}
	client := s.HTTP
	if client == nil {
		client = deliveryClient()
	}
	sent := 0
	for _, d := range list {
		secret := ""
		var sendErr error
		code := 0
		if d.secretRef != nil && s.Secrets != nil {
			secret, sendErr = s.Secrets.Resolve(ctx, d.tenant, *d.secretRef)
		}
		if sendErr == nil {
			var m Message
			_ = json.Unmarshal(d.payload, &m)
			body, err := render(d.kind, m, secret)
			if err != nil {
				sendErr = err
			} else {
				code, sendErr = s.post(ctx, client, d.kind, d.url, secret, body)
			}
		}
		_ = s.DB.InTenant(ctx, d.tenant, func(tx pgx.Tx) error {
			if sendErr == nil {
				sent++
				if _, err := tx.Exec(ctx, `UPDATE pm_outbox SET status='delivered', attempts=attempts+1, last_status=$2, last_error=NULL, delivered_at=now() WHERE id=$1`, d.id, code); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `UPDATE pm_connectors SET last_delivery_at=now(), last_error=NULL WHERE id=$1`, d.connector)
				return err
			}
			attempts := d.attempts + 1
			status := "pending"
			if attempts >= 8 || (code >= 400 && code < 500 && code != 408 && code != 429) {
				status = "dead" // a client error will not fix itself
			}
			backoff := time.Duration(1<<min(attempts, 10)) * 5 * time.Second
			msg := truncate(sendErr.Error(), 500)
			if _, err := tx.Exec(ctx, `UPDATE pm_outbox SET status=$2, attempts=$3, last_status=$4, last_error=$5, next_at=$6 WHERE id=$1`,
				d.id, status, attempts, code, msg, s.now().Add(backoff)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE pm_connectors SET last_error=$2 WHERE id=$1`, d.connector, msg)
			return err
		})
	}
	return sent, nil
}

func (s *Service) post(ctx context.Context, client *http.Client, kind, target, secret string, body map[string]any) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "aetherion-pm-sync/1")
	ts := strconv.FormatInt(s.now().Unix(), 10)
	switch kind {
	case "opsgenie":
		req.Header.Set("Authorization", "GenieKey "+secret)
	case "pagerduty":
		// the routing key travels in the body
	default:
		if secret != "" {
			req.Header.Set("X-Aetherion-Timestamp", ts)
			req.Header.Set("X-Aetherion-Signature", sign(secret, ts, b))
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s answered %d", hostOf(target), resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// RunDelivery delivers the outbox every interval until ctx ends.
func (s *Service) RunDelivery(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.Deliver(ctx, 100)
		}
	}
}

// ---- Inbound two-way sync (CAP-PMC-007) ----

// ConnectorTenant finds the tenant of a connector for an unauthenticated inbound webhook.
func (s *Service) ConnectorTenant(ctx context.Context, id string) (tenantID, cellID string, c *Connector, err error) {
	if !ids.Valid(id) {
		return "", "", nil, notFound("connector")
	}
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		if e := tx.QueryRow(ctx, `SELECT tenant_id::text, cell_id FROM pm_connectors WHERE id=$1`, id).Scan(&tenantID, &cellID); errors.Is(e, pgx.ErrNoRows) {
			return notFound("connector")
		} else if e != nil {
			return e
		}
		var e error
		c, e = scanConnector(tx.QueryRow(ctx, connectorSelect+` WHERE c.id=$1`, id))
		return e
	})
	return
}

// VerifyInbound checks the X-Hub-Signature-256 (HMAC-SHA256 of the body) that Jira and generic
// senders use, with the connector's inbound secret.
func (s *Service) VerifyInbound(ctx context.Context, tenantID string, c *Connector, body []byte, header string) error {
	if c.inboundSecretRef == nil {
		return forbidden("this connector does not accept inbound updates")
	}
	secret, err := s.Secrets.Resolve(ctx, tenantID, *c.inboundSecretRef)
	if err != nil {
		return err
	}
	got, ok := strings.CutPrefix(header, "sha256=")
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	if !ok || !hmac.Equal([]byte(got), []byte(hex.EncodeToString(m.Sum(nil)))) {
		return &Error{401, "invalid signature"}
	}
	return nil
}

// Inbound maps an external issue update to a work item (created or updated by external key).
type Inbound struct {
	ExtKey      string
	URL         string
	Title       string
	Description string
	Status      string
	Priority    string
	Type        string
	Deleted     bool
}

// ParseInbound reads a Jira webhook (jira:issue_created/updated/deleted), a ServiceNow
// business-rule payload, or the generic shape.
func ParseInbound(kind string, body []byte) (*Inbound, error) {
	switch kind {
	case "jira":
		var p struct {
			Event string `json:"webhookEvent"`
			Issue struct {
				Key    string `json:"key"`
				Self   string `json:"self"`
				Fields struct {
					Summary     string `json:"summary"`
					Description any    `json:"description"`
					Status      struct {
						Name           string `json:"name"`
						StatusCategory struct {
							Key string `json:"key"`
						} `json:"statusCategory"`
					} `json:"status"`
					Priority struct {
						Name string `json:"name"`
					} `json:"priority"`
					IssueType struct {
						Name string `json:"name"`
					} `json:"issuetype"`
				} `json:"fields"`
			} `json:"issue"`
		}
		if err := json.Unmarshal(body, &p); err != nil || p.Issue.Key == "" {
			return nil, bad("not a Jira issue webhook")
		}
		f := p.Issue.Fields
		in := &Inbound{ExtKey: p.Issue.Key, Title: f.Summary, Deleted: p.Event == "jira:issue_deleted"}
		if d, ok := f.Description.(string); ok {
			in.Description = d
		}
		in.Status = map[string]string{"new": "todo", "indeterminate": "in_progress", "done": "done"}[f.Status.StatusCategory.Key]
		if strings.EqualFold(f.Status.Name, "in review") {
			in.Status = "in_review"
		}
		in.Priority = map[string]string{"highest": "p0", "high": "p1", "medium": "p2", "low": "p3", "lowest": "p3"}[strings.ToLower(f.Priority.Name)]
		in.Type = map[string]string{"epic": "epic", "story": "story", "task": "task", "sub-task": "task", "bug": "bug"}[strings.ToLower(f.IssueType.Name)]
		if u, err := url.Parse(p.Issue.Self); err == nil && u.Host != "" {
			in.URL = u.Scheme + "://" + u.Host + "/browse/" + p.Issue.Key
		}
		return in, nil
	case "servicenow":
		var p struct {
			Number           string `json:"number"`
			ShortDescription string `json:"short_description"`
			Description      string `json:"description"`
			State            string `json:"state"`
			Priority         string `json:"priority"`
			URL              string `json:"url"`
		}
		if err := json.Unmarshal(body, &p); err != nil || p.Number == "" {
			return nil, bad("not a ServiceNow record payload")
		}
		in := &Inbound{ExtKey: p.Number, Title: p.ShortDescription, Description: p.Description, URL: p.URL, Type: "issue"}
		in.Status = map[string]string{"1": "todo", "new": "todo", "2": "in_progress", "in progress": "in_progress", "3": "blocked", "on hold": "blocked",
			"6": "done", "resolved": "done", "7": "done", "closed": "done", "8": "cancelled", "canceled": "cancelled"}[strings.ToLower(p.State)]
		in.Priority = map[string]string{"1": "p0", "2": "p1", "3": "p2", "4": "p3", "5": "p3"}[strings.SplitN(p.Priority, " ", 2)[0]]
		if strings.HasPrefix(p.Number, "CHG") {
			in.Type = "change"
		}
		return in, nil
	default:
		var p struct {
			Key, URL, Title, Description, Status, Priority, Type string
			Deleted                                              bool
		}
		if err := json.Unmarshal(body, &p); err != nil || p.Key == "" {
			return nil, bad("payload needs key, title and status")
		}
		return &Inbound{ExtKey: p.Key, URL: p.URL, Title: p.Title, Description: p.Description, Status: p.Status, Priority: p.Priority, Type: p.Type, Deleted: p.Deleted}, nil
	}
}

// ApplyInbound creates or updates the item linked to the external key. Deleted issues are
// cancelled, never removed. Updates arrive as actor connector:<name> and are not echoed back.
func (s *Service) ApplyInbound(ctx context.Context, tx pgx.Tx, tenantID, cellID string, c *Connector, in *Inbound) (*Item, string, error) {
	actor := "connector:" + c.Name
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM pm_items WHERE ext_system=$1 AND ext_key=$2`, c.Kind, in.ExtKey).Scan(&id)
	opt := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	if in.Deleted {
		in.Status = "cancelled"
	}
	if in.Status != "" && !slices.Contains(statuses, in.Status) {
		in.Status = ""
	}
	if in.Priority != "" && !slices.Contains(priorities, in.Priority) {
		in.Priority = ""
	}
	if err == pgx.ErrNoRows {
		if in.Deleted {
			return nil, "ignored", nil
		}
		typ := in.Type
		if !slices.Contains(itemTypes, typ) {
			typ = "issue"
		}
		title := in.Title
		if title == "" {
			title = in.ExtKey
		}
		x, err := s.CreateItem(ctx, tx, tenantID, cellID, actor, ItemInput{Type: typ, Title: &title, Description: opt(in.Description), Status: opt(in.Status),
			Priority: opt(in.Priority), ExtSystem: &c.Kind, ExtKey: &in.ExtKey, ExtURL: opt(in.URL), Labels: &[]string{c.Kind}})
		return x, "created", err
	}
	if err != nil {
		return nil, "", err
	}
	x, err := s.UpdateItem(ctx, tx, tenantID, cellID, actor, id, ItemInput{Title: opt(in.Title), Description: opt(in.Description), Status: opt(in.Status),
		Priority: opt(in.Priority), ExtURL: opt(in.URL)})
	return x, "updated", err
}

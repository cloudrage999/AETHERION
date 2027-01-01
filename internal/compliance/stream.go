package compliance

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
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/auditexport"
)

// An audit stream sends every audit entry of an organization to a system outside, such as a log
// collector, in order and at least once. The lines are those of an audit export, so the receiver can
// check the hash chain itself and notices an entry that is missing or was changed here later.

const (
	maxStreams     = 5
	streamBatch    = 200
	streamMaxBytes = 2 << 20
	streamTimeout  = 15 * time.Second
	streamsAtOnce  = 8
)

// AllowPrivateStreams lets streams go to private addresses, such as a collector in the same network.
var AllowPrivateStreams = false

// SecretResolver reads a secret reference.
type SecretResolver interface {
	Resolve(ctx context.Context, tenantID, ref string) (string, error)
}

// Stream is one destination.
type Stream struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	URL        string     `json:"url"`
	Signed     bool       `json:"signed"`
	Authorized bool       `json:"authorized"`
	Enabled    bool       `json:"enabled"`
	LastSeq    int64      `json:"last_seq"` // the last entry the destination confirmed
	Behind     int64      `json:"behind"`   // entries not delivered yet
	LastSentAt *time.Time `json:"last_sent_at,omitempty"`
	LastError  string     `json:"last_error"`
	Failures   int        `json:"failures"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	signRef    string
	authRef    string
}

// StreamInput declares a destination.
type StreamInput struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	SigningRef string `json:"signing_secret_ref"` // signs each request, see X-Aetherion-Signature
	AuthRef    string `json:"authorization_ref"`  // value of the Authorization header
	FromStart  bool   `json:"from_start"`         // also send what the log holds already
}

const streamSelect = `SELECT s.id,s.name,s.url,s.signing_ref,s.auth_ref,s.enabled,s.last_seq,
	greatest(0,(SELECT coalesce(max(seq),0) FROM audit_log a WHERE a.tenant_id=s.tenant_id)-s.last_seq),s.last_sent_at,s.last_error,s.failures,s.created_by,s.created_at FROM audit_streams s `

func scanStream(r pgx.Row) (*Stream, error) {
	x := &Stream{}
	err := r.Scan(&x.ID, &x.Name, &x.URL, &x.signRef, &x.authRef, &x.Enabled, &x.LastSeq, &x.Behind, &x.LastSentAt, &x.LastError, &x.Failures, &x.CreatedBy, &x.CreatedAt)
	x.Signed, x.Authorized = x.signRef != "", x.authRef != ""
	return x, err
}

// Streams lists the destinations.
func (s *Service) Streams(ctx context.Context, tx pgx.Tx) ([]Stream, error) {
	rows, err := tx.Query(ctx, streamSelect+`ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Stream, error) {
		x, err := scanStream(r)
		return *x, err
	})
}

// AddStream declares a destination. Secrets are given as references and never read back.
func (s *Service) AddStream(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in StreamInput) (*Stream, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 120 {
		return nil, bad("name must be 1 to 120 characters")
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && (u.Scheme != "http" || !AllowPrivateStreams)) {
		return nil, bad("url must be an https address without credentials")
	}
	for _, ref := range []string{in.SigningRef, in.AuthRef} {
		if ref == "" {
			continue
		}
		if s.Secrets == nil {
			return nil, bad("secrets are not available")
		}
		if v, err := s.Secrets.Resolve(ctx, tenantID, ref); err != nil || v == "" {
			return nil, bad("the secret %s cannot be read", ref)
		}
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('audit_streams:' || $1, 0))`, tenantID); err != nil {
		return nil, err
	}
	var n int
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT count(*),coalesce(bool_or(name=$1),false) FROM audit_streams`, in.Name).Scan(&n, &taken); err != nil {
		return nil, err
	}
	if taken {
		return nil, &Error{409, "a stream with this name exists"}
	}
	if n >= maxStreams {
		return nil, &Error{409, fmt.Sprintf("an organization has at most %d streams", maxStreams)}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO audit_streams(id,tenant_id,cell_id,name,url,signing_ref,auth_ref,last_seq,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,(SELECT coalesce(CASE WHEN $8 THEN min(seq)-1 ELSE max(seq) END,0) FROM audit_log WHERE tenant_id=$2),$9)`,
		id, tenantID, cellID, in.Name, in.URL, in.SigningRef, in.AuthRef, in.FromStart, actor); err != nil {
		return nil, err
	}
	return scanStream(tx.QueryRow(ctx, streamSelect+`WHERE s.id=$1`, id))
}

// SetStream pauses a destination or goes on where it stopped.
func (s *Service) SetStream(ctx context.Context, tx pgx.Tx, id string, enabled bool) (*Stream, error) {
	tag, err := tx.Exec(ctx, `UPDATE audit_streams SET enabled=$2,failures=0,next_attempt_at=now() WHERE id=$1`, id, enabled)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, db.ErrNotFound
	}
	return scanStream(tx.QueryRow(ctx, streamSelect+`WHERE s.id=$1`, id))
}

// RemoveStream stops sending to a destination. What it received stays there.
func (s *Service) RemoveStream(ctx context.Context, tx pgx.Tx, id string) (name string, err error) {
	err = tx.QueryRow(ctx, `DELETE FROM audit_streams WHERE id=$1 RETURNING name`, id).Scan(&name)
	return name, db.NotFound(err)
}

// streamHTTP refuses private addresses when the connection is made, after the name was resolved, and
// follows no redirect: either would let a destination be pointed at a service inside.
var streamHTTP = &http.Client{
	Timeout:       streamTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute, TLSHandshakeTimeout: 10 * time.Second, DialContext: (&net.Dialer{Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || (!AllowPrivateStreams && (ip.IsLoopback() || ip.IsPrivate())) {
				return errors.New("the address is private; AETHER_AUDIT_STREAM_ALLOW_PRIVATE=true allows a collector in the same network")
			}
			return nil
		}}).DialContext},
}

// SignStream computes the X-Aetherion-Signature header of a request.
func SignStream(secret, timestamp string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(timestamp + "."))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// SendStreams delivers what is due, at most a few batches for each destination, and returns the
// number of entries the destinations confirmed.
func (s *Service) SendStreams(ctx context.Context) (int, error) {
	type due struct{ id, tenant string }
	var list []due
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text,tenant_id::text FROM audit_streams WHERE enabled AND next_attempt_at<=now() ORDER BY last_sent_at NULLS FIRST LIMIT 500`)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (d due, err error) {
			err = r.Scan(&d.id, &d.tenant)
			return
		})
		return err
	}); err != nil {
		return 0, err
	}
	// Side by side, and each for a limited time, so one organization's slow destination does not hold
	// up the others.
	var sent atomic.Int64
	var g errgroup.Group
	g.SetLimit(streamsAtOnce)
	for _, d := range list {
		g.Go(func() error {
			ctx, cancel := context.WithTimeout(ctx, 2*streamTimeout)
			defer cancel()
			for range 10 {
				n, err := s.sendBatch(ctx, d.tenant, d.id)
				sent.Add(int64(n))
				if err != nil && s.Log != nil && ctx.Err() == nil {
					s.Log.Warn("audit stream", "stream", d.id, "err", err)
				}
				if err != nil || n == 0 || ctx.Err() != nil {
					return nil
				}
			}
			return nil
		})
	}
	err := g.Wait()
	return int(sent.Load()), err
}

// sendBatch sends the next entries of one stream. The request is made outside a transaction, and the
// position moves only after the destination confirmed.
func (s *Service) sendBatch(ctx context.Context, tenantID, id string) (int, error) {
	var x *Stream
	var body bytes.Buffer
	n, last := 0, int64(0)
	gap := ""
	if err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		if x, err = scanStream(tx.QueryRow(ctx, streamSelect+`WHERE s.id=$1 AND s.enabled`, id)); err != nil {
			if err == pgx.ErrNoRows {
				x = nil
				return nil
			}
			return err
		}
		rows, err := tx.Query(ctx, `SELECT seq,ts,actor,actor_kind,action,target,outcome,request_id,payload,payload_hash,prev_hash,entry_hash
			FROM audit_log WHERE tenant_id=$1 AND seq>$2 ORDER BY seq LIMIT $3`, tenantID, x.LastSeq, streamBatch)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e := auditexport.Entry{Type: "entry"}
			if err := rows.Scan(&e.Seq, &e.TS, &e.Actor, &e.ActorKind, &e.Action, &e.Target, &e.Outcome, &e.RequestID, &e.Payload, &e.PayloadHash, &e.PrevHash, &e.EntryHash); err != nil {
				return err
			}
			b, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if n > 0 && body.Len()+len(b) > streamMaxBytes {
				break
			}
			if n == 0 && x.LastSeq > 0 && e.Seq != x.LastSeq+1 {
				gap = fmt.Sprintf("entries %d to %d were removed by retention before they could be sent", x.LastSeq+1, e.Seq-1)
			}
			body.Write(append(b, '\n'))
			n++
			last = e.Seq
		}
		return rows.Err()
	}); err != nil || x == nil || n == 0 {
		return 0, err
	}
	err := s.postStream(ctx, tenantID, x, n, last, body.Bytes())
	return n * map[bool]int{true: 1}[err == nil], s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if err != nil {
			wait := time.Duration(1<<min(x.Failures, 9)) * 5 * time.Second // 5 s to about 40 min
			_, err := tx.Exec(ctx, `UPDATE audit_streams SET failures=failures+1,last_error=$2,next_attempt_at=now()+make_interval(secs=>$3) WHERE id=$1 AND last_seq=$4`, id, short(err.Error(), 500), wait.Seconds(), x.LastSeq)
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE audit_streams SET last_seq=$2,last_sent_at=now(),failures=0,last_error=$4 WHERE id=$1 AND last_seq=$3`, id, last, x.LastSeq, gap)
		return err
	})
}

func short(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

func (s *Service) postStream(ctx context.Context, tenantID string, x *Stream, n int, last int64, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, "POST", x.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "aetherion-audit-stream/1")
	req.Header.Set("X-Aetherion-Last-Seq", strconv.FormatInt(last, 10))
	req.Header.Set("X-Aetherion-Count", strconv.Itoa(n))
	if x.authRef != "" {
		v, err := s.Secrets.Resolve(ctx, tenantID, x.authRef)
		if err != nil {
			return errors.New("the authorization secret cannot be read")
		}
		req.Header.Set("Authorization", strings.TrimSpace(v))
	}
	if x.signRef != "" {
		v, err := s.Secrets.Resolve(ctx, tenantID, x.signRef)
		if err != nil {
			return errors.New("the signing secret cannot be read")
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-Aetherion-Timestamp", ts)
		req.Header.Set("X-Aetherion-Signature", SignStream(v, ts, body))
	}
	resp, err := streamHTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the address may carry a token in its path
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the destination answered %d", resp.StatusCode)
	}
	return nil
}

// RunStreams runs SendStreams until ctx ends.
func (s *Service) RunStreams(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.SendStreams(ctx); err != nil && s.Log != nil {
				s.Log.Warn("audit streams", "err", err)
			}
		}
	}
}

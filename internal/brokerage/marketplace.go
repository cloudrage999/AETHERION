package brokerage

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Provider marketplace feeds (CAP-BRK-012). A resource provider publishes its offerings as a
// signed feed at a URL of its own. An organization subscribes to the feed with the publisher's
// Ed25519 public key; each refresh fetches the feed, verifies the signature, refuses replays
// (the sequence must grow) and expired feeds, and syncs the publisher's offerings into the
// catalog as source "marketplace": new and changed offerings are saved, withdrawn ones retired.
// A feed can never make an offering provision automatically or point at the organization's
// own resources, and a feed that fails verification changes nothing.

// FeedEnvelope is what a publisher serves: the payload bytes and a detached signature over them.
type FeedEnvelope struct {
	Payload   string `json:"payload"`   // base64 of the FeedPayload JSON
	Signature string `json:"signature"` // base64 Ed25519 signature over the decoded payload
}

// FeedPayload is the signed content.
type FeedPayload struct {
	Publisher string     `json:"publisher"`
	Sequence  int64      `json:"sequence"`
	IssuedAt  time.Time  `json:"issued_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	Offerings []Offering `json:"offerings"`
}

// Feed is one marketplace subscription.
type Feed struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	URL           string     `json:"url"`
	Publisher     string     `json:"publisher"`
	KeyID         string     `json:"key_fingerprint"`
	Status        string     `json:"status"` // active | failed | paused
	Sequence      int64      `json:"sequence"`
	IssuedAt      *time.Time `json:"issued_at,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	Offerings     int        `json:"offerings"`
	LastFetchedAt *time.Time `json:"last_fetched_at,omitempty"`
	LastError     *string    `json:"last_error,omitempty"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
}

// FeedInput subscribes to a feed.
type FeedInput struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Publisher string `json:"publisher"`
	PublicKey string `json:"public_key"` // base64 Ed25519 public key
}

// SyncResult is what one refresh did.
type SyncResult struct {
	Feed     *Feed    `json:"feed"`
	Saved    int      `json:"saved"`
	Retired  int      `json:"retired"`
	Stripped []string `json:"stripped,omitempty"` // fields a feed may not set, removed
}

// AllowPrivateFeeds lets feed URLs reach private addresses and plain http (tests, private
// marketplaces on an internal network).
var AllowPrivateFeeds = false

var feedNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)

func privateAddr(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// feedClient refuses private addresses at connect time, so DNS changes cannot reach them.
var feedClient = &http.Client{Timeout: 30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("feeds may not redirect") },
	Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: (&net.Dialer{Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			if AllowPrivateFeeds {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip != nil && privateAddr(ip) {
				return errors.New("refusing to connect to a private address")
			}
			return nil
		}}).DialContext}}

func feedKey(b64 string) (ed25519.PublicKey, string, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, "", bad("public_key must be a base64 Ed25519 public key (32 bytes)")
	}
	sum := sha256.Sum256(k)
	return ed25519.PublicKey(k), "sha256:" + hex.EncodeToString(sum[:8]), nil
}

const feedCols = `id::text, name, url, publisher, key_fingerprint, status, sequence, issued_at, expires_at,
	(SELECT count(*) FROM brk_offerings o WHERE o.marketplace_feed_id=f.id AND o.status='active'), last_fetched_at, last_error, created_by, created_at`

func scanFeed(r pgx.Row) (*Feed, error) {
	var f Feed
	err := r.Scan(&f.ID, &f.Name, &f.URL, &f.Publisher, &f.KeyID, &f.Status, &f.Sequence, &f.IssuedAt, &f.ExpiresAt, &f.Offerings, &f.LastFetchedAt,
		&f.LastError, &f.CreatedBy, &f.CreatedAt)
	return &f, err
}

// Subscribe adds a marketplace feed. Nothing is fetched until the first refresh.
func (s *Service) Subscribe(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in FeedInput) (*Feed, error) {
	if !feedNameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-41 lowercase letters, digits or dashes")
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && !(AllowPrivateFeeds && u.Scheme == "http")) {
		return nil, bad("url must be an https URL without credentials")
	}
	in.Publisher = strings.TrimSpace(in.Publisher)
	if in.Publisher == "" || len(in.Publisher) > 120 {
		return nil, bad("publisher is required (at most 120 characters)")
	}
	_, fp, err := feedKey(in.PublicKey)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO brk_marketplace_feeds (id, tenant_id, cell_id, name, url, publisher, public_key, key_fingerprint, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, tenantID, cellID, in.Name, in.URL, in.Publisher, strings.TrimSpace(in.PublicKey), fp, actor); err != nil {
		if strings.Contains(err.Error(), "brk_marketplace_feeds_tenant_id_name_key") {
			return nil, conflict("feed %s exists", in.Name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.feed.subscribed", "brk_feed:"+id, map[string]any{"name": in.Name, "url": in.URL,
		"publisher": in.Publisher, "key_fingerprint": fp}); err != nil {
		return nil, err
	}
	return s.Feed(ctx, tx, id)
}

// Feed loads one feed.
func (s *Service) Feed(ctx context.Context, tx pgx.Tx, id string) (*Feed, error) {
	if !ids.Valid(id) {
		return nil, notFound("feed")
	}
	f, err := scanFeed(tx.QueryRow(ctx, `SELECT `+feedCols+` FROM brk_marketplace_feeds f WHERE id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("feed")
	}
	return f, err
}

// Feeds lists feeds.
func (s *Service) Feeds(ctx context.Context, tx pgx.Tx) ([]Feed, error) {
	rows, err := tx.Query(ctx, `SELECT `+feedCols+` FROM brk_marketplace_feeds f ORDER BY name`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Feed, error) {
		f, err := scanFeed(r)
		return *f, err
	})
	if out == nil {
		out = []Feed{}
	}
	return out, err
}

func fetchFeed(ctx context.Context, raw string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := feedClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("the feed answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
	if err != nil {
		return nil, fmt.Errorf("fetch failed: %v", err)
	}
	if len(b) > 8<<20 {
		return nil, errors.New("the feed is larger than 8 MiB")
	}
	return b, nil
}

// verifyFeed checks the envelope against the key and the publisher, sequence and expiry rules.
func verifyFeed(body []byte, key ed25519.PublicKey, publisher string, lastSeq int64, now time.Time) (*FeedPayload, error) {
	var env FeedEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, errors.New("the feed is not a signed envelope ({payload, signature})")
	}
	payload, err1 := base64.StdEncoding.DecodeString(env.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(env.Signature)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("the feed's payload or signature is not valid base64")
	}
	if !ed25519.Verify(key, payload, sig) {
		return nil, errors.New("the signature does not verify with the subscribed key")
	}
	var p FeedPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, errors.New("the signed payload is not a feed")
	}
	switch {
	case p.Publisher != publisher:
		return nil, fmt.Errorf("the feed is signed for publisher %q, not %q", p.Publisher, publisher)
	case p.Sequence <= lastSeq:
		return nil, fmt.Errorf("sequence %d is not newer than %d (a replayed or rolled-back feed)", p.Sequence, lastSeq)
	case !p.ExpiresAt.After(now):
		return nil, fmt.Errorf("the feed expired at %s", p.ExpiresAt.Format(time.RFC3339))
	case p.IssuedAt.After(now.Add(10 * time.Minute)):
		return nil, errors.New("the feed is issued in the future")
	case len(p.Offerings) > 1000:
		return nil, errors.New("a feed carries at most 1000 offerings")
	}
	return &p, nil
}

// RefreshFeed fetches, verifies and syncs one feed. A feed that fails verification is marked
// failed with the reason and its offerings stay as they were.
func (s *Service) RefreshFeed(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*SyncResult, error) {
	f, err := s.Feed(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if f.Status == "paused" {
		return nil, conflict("feed %s is paused", f.Name)
	}
	var pub string
	if err := tx.QueryRow(ctx, `SELECT public_key FROM brk_marketplace_feeds WHERE id=$1`, id).Scan(&pub); err != nil {
		return nil, err
	}
	key, _, err := feedKey(pub)
	if err != nil {
		return nil, err
	}
	fctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	body, ferr := fetchFeed(fctx, f.URL)
	cancel()
	var p *FeedPayload
	if ferr == nil {
		p, ferr = verifyFeed(body, key, f.Publisher, f.Sequence, s.now())
	}
	if ferr != nil {
		msg := ferr.Error()
		if _, err := tx.Exec(ctx, `UPDATE brk_marketplace_feeds SET status='failed', last_error=$2, last_fetched_at=now() WHERE id=$1`, id, msg); err != nil {
			return nil, err
		}
		if err := s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.feed.rejected", "brk_feed:"+id, map[string]any{"reason": msg}); err != nil {
			return nil, err
		}
		f, err := s.Feed(ctx, tx, id)
		return &SyncResult{Feed: f}, err
	}
	res := &SyncResult{}
	seen := map[string]bool{}
	stripped := map[string]bool{}
	for i, o := range p.Offerings {
		o.Name = f.Name + "/" + strings.TrimSpace(o.Name)
		if seen[o.Name] {
			return nil, bad("offering %d: %s appears twice in the feed", i+1, o.Name)
		}
		seen[o.Name] = true
		// A feed describes the publisher's offerings only.
		o.ProviderName, o.Source, o.PriceSource, o.PriceAsOf = f.Publisher, "marketplace", "marketplace", p.IssuedAt
		if o.Provision != nil {
			o.Provision, stripped["provision"] = nil, true
		}
		if o.ResourceID != nil {
			o.ResourceID, stripped["resource_id"] = nil, true
		}
		if o.SourceURL == "" {
			o.SourceURL = f.URL
		}
		saved, err := s.PutOffering(ctx, tx, tenantID, cellID, actor, o)
		if err != nil {
			return nil, bad("offering %d (%s): %v", i+1, o.Name, err)
		}
		if _, err := tx.Exec(ctx, `UPDATE brk_offerings SET marketplace_feed_id=$2 WHERE id=$1`, saved.ID, id); err != nil {
			return nil, err
		}
		res.Saved++
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	tag, err := tx.Exec(ctx, `UPDATE brk_offerings SET status='retired', updated_at=now() WHERE marketplace_feed_id=$1 AND status='active' AND NOT (name = ANY($2))`, id, names)
	if err != nil {
		return nil, err
	}
	res.Retired = int(tag.RowsAffected())
	for k := range stripped {
		res.Stripped = append(res.Stripped, k)
	}
	if _, err := tx.Exec(ctx, `UPDATE brk_marketplace_feeds SET status='active', last_error=NULL, last_fetched_at=now(), sequence=$2, issued_at=$3, expires_at=$4 WHERE id=$1`,
		id, p.Sequence, p.IssuedAt, p.ExpiresAt); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.feed.synced", "brk_feed:"+id, map[string]any{"sequence": p.Sequence, "saved": res.Saved,
		"retired": res.Retired, "stripped": res.Stripped}); err != nil {
		return nil, err
	}
	res.Feed, err = s.Feed(ctx, tx, id)
	return res, err
}

// Unsubscribe removes a feed and retires its offerings; requests already made keep their records.
func (s *Service) Unsubscribe(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) error {
	if _, err := s.Feed(ctx, tx, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE brk_offerings SET status='retired', marketplace_feed_id=NULL, updated_at=now() WHERE marketplace_feed_id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM brk_marketplace_feeds WHERE id=$1`, id); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, cellID, actor, "brokerage.feed.unsubscribed", "brk_feed:"+id, nil)
}

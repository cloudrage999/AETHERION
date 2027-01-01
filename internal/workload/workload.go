// Package workload issues and checks workload identities for execution-plane workers
// (CAP-SEC-019). Each cell runs its own certificate authority. A worker enrolls once with a
// single-use enrollment token that expires within hours, and is given a client certificate
// valid for CertTTL (24 hours by default). The certificate names the worker with a URI SAN,
// spiffe://aetherion/<cell>/worker/<id>. The worker renews it over mutual TLS before it
// expires. A revoked worker's certificate stops working on its next request, because every
// request checks that the serial is still the worker's current or previous one.
package workload

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Sealer seals the CA key with the platform master key.
type Sealer interface {
	Seal(plaintext []byte, aad string) (nonce, ciphertext []byte, err error)
	Open(nonce, ciphertext []byte, aad string) ([]byte, error)
}

// Service manages one cell's workload CA and workers.
type Service struct {
	DB      *db.DB
	Sealer  Sealer
	CellID  string
	CertTTL time.Duration // default 24h
	Now     func() time.Time

	mu     sync.Mutex
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
}

// Error is a refusal with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func refuse(code int, f string, a ...any) error { return &Error{code, fmt.Sprintf(f, a...)} }

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,62}$`)

// MaxEnrollmentTTL bounds how long an enrollment token stays usable.
const MaxEnrollmentTTL = 24 * time.Hour

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) ttl() time.Duration {
	if s.CertTTL <= 0 {
		return 24 * time.Hour
	}
	return s.CertTTL
}

// TrustDomain is the SPIFFE-style identity prefix of this cell's workers.
func (s *Service) TrustDomain() string { return "spiffe://aetherion/" + s.CellID + "/worker/" }

// CA returns the cell's CA certificate, creating the CA on first use.
func (s *Service) CA(ctx context.Context) (*x509.Certificate, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.caCert != nil {
		return s.caCert, s.caPEM, nil
	}
	aad := "workload-ca:" + s.CellID
	var certPEM string
	var nonce, sealed []byte
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT cert_pem, key_nonce, key_sealed FROM workload_ca WHERE cell_id=$1`, s.CellID).Scan(&certPEM, &nonce, &sealed)
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "AETHERION workload CA " + s.CellID, Organization: []string{"AETHERION"}},
			NotBefore: s.now().Add(-time.Hour), NotAfter: s.now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			return err
		}
		kder, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return err
		}
		if nonce, sealed, err = s.Sealer.Seal(kder, aad); err != nil {
			return err
		}
		certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		// Two control planes starting at once: the first insert wins and both use it.
		if _, err := tx.Exec(ctx, `INSERT INTO workload_ca(cell_id,cert_pem,key_nonce,key_sealed) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
			s.CellID, certPEM, nonce, sealed); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT cert_pem, key_nonce, key_sealed FROM workload_ca WHERE cell_id=$1`, s.CellID).Scan(&certPEM, &nonce, &sealed)
	})
	if err != nil {
		return nil, nil, err
	}
	kder, err := s.Sealer.Open(nonce, sealed, aad)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParseECPrivateKey(kder)
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		return nil, nil, errors.New("workload CA certificate is unreadable")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, nil, err
	}
	s.caCert, s.caKey, s.caPEM = cert, key, []byte(certPEM)
	return cert, s.caPEM, nil
}

// Pool returns a certificate pool holding the CA, for tls.Config.ClientCAs.
func (s *Service) Pool(ctx context.Context) (*x509.CertPool, error) {
	ca, _, err := s.CA(ctx)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	p.AddCert(ca)
	return p, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func (s *Service) event(ctx context.Context, tx pgx.Tx, worker, action, actor string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO worker_events(worker_id,action,actor,detail) VALUES ($1,$2,$3,$4)`, worker, action, actor, detail)
	return err
}

// Enrollment is a newly created enrollment; Token is shown once.
type Enrollment struct {
	ID        string    `json:"id"`
	WorkerID  string    `json:"worker_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// CreateEnrollment issues a single-use enrollment token for one central worker id.
func (s *Service) CreateEnrollment(ctx context.Context, actor, workerID string, ttl time.Duration) (*Enrollment, error) {
	return s.enrollment(ctx, actor, workerID, ttl, "", "")
}

// SiteRe is the syntax of a site name.
var SiteRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// CreateEdgeEnrollment issues a single-use enrollment token for an edge agent of one
// organization and site (CAP-KRN-003). The worker id must be new or already an edge agent
// of the same organization and site: an organization can never take over another's worker
// or a central one.
func (s *Service) CreateEdgeEnrollment(ctx context.Context, actor, tenantID, site, workerID string, ttl time.Duration) (*Enrollment, error) {
	if !SiteRe.MatchString(site) {
		return nil, refuse(400, "site must be 1-63 lowercase letters, digits or '-'")
	}
	return s.enrollment(ctx, actor, workerID, ttl, tenantID, site)
}

func (s *Service) enrollment(ctx context.Context, actor, workerID string, ttl time.Duration, tenantID, site string) (*Enrollment, error) {
	if !idRe.MatchString(workerID) {
		return nil, refuse(400, "worker id must be 2-63 lowercase letters, digits, '.' or '-'")
	}
	if ttl <= 0 || ttl > MaxEnrollmentTTL {
		return nil, refuse(400, "enrollment tokens last 1 minute to 24 hours")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	e := &Enrollment{ID: ids.New(), WorkerID: workerID, Token: "aew_" + base64.RawURLEncoding.EncodeToString(raw), ExpiresAt: s.now().Add(ttl).UTC()}
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		var status string
		var wt, ws *string
		err := tx.QueryRow(ctx, `SELECT status, tenant_id::text, site FROM workers WHERE id=$1`, workerID).Scan(&status, &wt, &ws)
		if err == nil && status == "revoked" {
			return refuse(409, "worker %s is revoked; enroll it under a new id", workerID)
		}
		if err == nil && (deref(wt) != tenantID || deref(ws) != site) {
			return refuse(409, "worker id %s is already in use elsewhere; choose another", workerID)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO worker_enrollments(id,cell_id,worker_id,token_hash,expires_at,created_by,tenant_id,site) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			e.ID, s.CellID, workerID, hashToken(e.Token), e.ExpiresAt, actor, nullable(tenantID), nullable(site)); err != nil {
			return err
		}
		return s.event(ctx, tx, workerID, "enrollment_created", actor, map[string]any{"enrollment_id": e.ID, "expires_at": e.ExpiresAt})
	})
	if err != nil {
		return nil, err
	}
	return e, nil
}

// Issued is a signed client certificate.
type Issued struct {
	WorkerID  string    `json:"worker_id"`
	CertPEM   string    `json:"certificate"`
	CAPEM     string    `json:"ca_certificate"`
	Serial    string    `json:"serial"`
	NotAfter  time.Time `json:"not_after"`
	SPIFFEURI string    `json:"spiffe_id"`
}

// parseCSR checks a CSR's signature and key type; the worker keeps its private key.
func parseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return nil, refuse(400, "csr must be a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, refuse(400, "csr is invalid or its signature does not verify")
	}
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, refuse(400, "ECDSA keys must use P-256 or P-384")
		}
	case ed25519.PublicKey:
	default:
		return nil, refuse(400, "worker keys must be ECDSA (P-256/P-384) or Ed25519")
	}
	return csr, nil
}

func (s *Service) sign(ctx context.Context, workerID string, csr *x509.CertificateRequest) (*Issued, *x509.Certificate, error) {
	ca, caPEM, err := s.CA(ctx)
	if err != nil {
		return nil, nil, err
	}
	u, _ := url.Parse(s.TrustDomain() + workerID)
	now := s.now()
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: workerID, Organization: []string{"AETHERION worker"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(s.ttl()), URIs: []*url.URL{u},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, csr.PublicKey, s.caKey)
	if err != nil {
		return nil, nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	return &Issued{WorkerID: workerID, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CAPEM: string(caPEM),
		Serial: cert.SerialNumber.Text(16), NotAfter: cert.NotAfter.UTC(), SPIFFEURI: u.String()}, cert, nil
}

// Enroll redeems an enrollment token for a first certificate.
func (s *Service) Enroll(ctx context.Context, token, workerID, csrPEM string) (*Issued, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	var out *Issued
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		var id, wid string
		var exp time.Time
		var used *time.Time
		var tenantID, site *string
		err := tx.QueryRow(ctx, `SELECT id, worker_id, expires_at, used_at, tenant_id::text, site FROM worker_enrollments WHERE token_hash=$1 AND cell_id=$2 FOR UPDATE`,
			hashToken(token), s.CellID).Scan(&id, &wid, &exp, &used, &tenantID, &site)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(401, "unknown enrollment token")
		}
		if err != nil {
			return err
		}
		switch {
		case used != nil:
			return refuse(401, "enrollment token already used")
		case !s.now().Before(exp):
			return refuse(401, "enrollment token expired")
		case wid != workerID:
			return refuse(401, "enrollment token was issued for another worker id")
		}
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM workers WHERE id=$1`, workerID).Scan(&status); err == nil && status == "revoked" {
			return refuse(403, "worker %s is revoked", workerID)
		}
		iss, cert, err := s.sign(ctx, workerID, csr)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE worker_enrollments SET used_at=now() WHERE id=$1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO workers(id,cell_id,status,cert_serial,cert_not_after,enrolled_by,tenant_id,site) VALUES ($1,$2,'active',$3,$4,$5,$6,$7)
			ON CONFLICT (id) DO UPDATE SET status='active', prev_serial=workers.cert_serial, cert_serial=$3, cert_not_after=$4, enrolled_by=$5, enrolled_at=now(), tenant_id=$6, site=$7`,
			workerID, s.CellID, iss.Serial, cert.NotAfter, "enrollment:"+id, tenantID, site); err != nil {
			return err
		}
		out = iss
		return s.event(ctx, tx, workerID, "enrolled", "enrollment:"+id, map[string]any{"serial": iss.Serial, "not_after": iss.NotAfter})
	})
	return out, err
}

// WorkerID extracts the worker id from a certificate issued by this cell's CA.
func (s *Service) WorkerID(cert *x509.Certificate) (string, bool) {
	for _, u := range cert.URIs {
		if id, ok := strings.CutPrefix(u.String(), s.TrustDomain()); ok && idRe.MatchString(id) {
			return id, true
		}
	}
	return "", false
}

// Authenticate checks a client certificate the TLS layer already verified against the CA:
// it must name an active worker and carry that worker's current (or just-replaced) serial.
func (s *Service) Authenticate(ctx context.Context, cert *x509.Certificate) (string, error) {
	id, ok := s.WorkerID(cert)
	if !ok {
		return "", refuse(401, "client certificate does not carry a worker identity of this cell")
	}
	if s.now().After(cert.NotAfter) {
		return "", refuse(401, "client certificate expired")
	}
	ser := cert.SerialNumber.Text(16)
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		var status string
		var cur, prev *string
		if err := tx.QueryRow(ctx, `SELECT status, cert_serial, prev_serial FROM workers WHERE id=$1`, id).Scan(&status, &cur, &prev); errors.Is(err, pgx.ErrNoRows) {
			return refuse(401, "unknown worker")
		} else if err != nil {
			return err
		}
		if status != "active" {
			return refuse(401, "worker %s is revoked", id)
		}
		if (cur == nil || *cur != ser) && (prev == nil || *prev != ser) {
			return refuse(401, "certificate is no longer current for worker %s", id)
		}
		_, err := tx.Exec(ctx, `UPDATE workers SET last_seen_at=now() WHERE id=$1 AND (last_seen_at IS NULL OR last_seen_at < now() - interval '30 seconds')`, id)
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// Renew issues a fresh certificate to a worker authenticated with its current one. The
// previous serial stays valid so in-flight requests made with it still succeed, but only
// the current certificate can renew, so a superseded certificate cannot extend itself.
func (s *Service) Renew(ctx context.Context, current *x509.Certificate, csrPEM string) (*Issued, error) {
	id, err := s.Authenticate(ctx, current)
	if err != nil {
		return nil, err
	}
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	iss, cert, err := s.sign(ctx, id, csr)
	if err != nil {
		return nil, err
	}
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE workers SET prev_serial=cert_serial, cert_serial=$2, cert_not_after=$3, renewed_at=now() WHERE id=$1 AND status='active' AND cert_serial=$4`,
			id, iss.Serial, cert.NotAfter, current.SerialNumber.Text(16))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return refuse(401, "renewal needs worker %s's current certificate", id)
		}
		return s.event(ctx, tx, id, "renewed", "worker:"+id, map[string]any{"serial": iss.Serial, "not_after": iss.NotAfter})
	})
	if err != nil {
		return nil, err
	}
	return iss, nil
}

// Revoke stops a worker's certificates from working, effective on its next request.
func (s *Service) Revoke(ctx context.Context, actor, id string) error {
	return s.revoke(ctx, actor, "", id)
}

// RevokeEdge revokes one of an organization's edge agents.
func (s *Service) RevokeEdge(ctx context.Context, actor, tenantID, id string) error {
	return s.revoke(ctx, actor, tenantID, id)
}

func (s *Service) revoke(ctx context.Context, actor, tenantID, id string) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		if tenantID != "" {
			var t *string
			if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM workers WHERE id=$1`, id).Scan(&t); err != nil || deref(t) != tenantID {
				return refuse(404, "not found")
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE workers SET status='revoked', revoked_at=now(), revoked_by=$2 WHERE id=$1 AND status='active'`, id, actor)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var st string
			if err := tx.QueryRow(ctx, `SELECT status FROM workers WHERE id=$1`, id).Scan(&st); err != nil {
				return refuse(404, "not found")
			}
			return nil // already revoked
		}
		if _, err := tx.Exec(ctx, `UPDATE worker_enrollments SET used_at=now() WHERE worker_id=$1 AND used_at IS NULL`, id); err != nil {
			return err
		}
		return s.event(ctx, tx, id, "revoked", actor, nil)
	})
}

// Worker is one enrolled worker.
type Worker struct {
	ID           string     `json:"id"`
	Status       string     `json:"status"`
	TenantID     *string    `json:"tenant_id,omitempty"` // edge agents only
	Site         *string    `json:"site,omitempty"`
	CertSerial   *string    `json:"cert_serial,omitempty"`
	CertNotAfter *time.Time `json:"cert_not_after,omitempty"`
	EnrolledAt   time.Time  `json:"enrolled_at"`
	RenewedAt    *time.Time `json:"renewed_at,omitempty"`
	LastSeenAt   *time.Time `json:"last_seen_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokedBy    *string    `json:"revoked_by,omitempty"`
}

// List lists this cell's workers.
func (s *Service) List(ctx context.Context) ([]Worker, error) { return s.list(ctx, "") }

// EdgeAgents lists one organization's edge agents.
func (s *Service) EdgeAgents(ctx context.Context, tenantID string) ([]Worker, error) {
	return s.list(ctx, tenantID)
}

// Placement returns where an authenticated worker runs: zero for central workers.
func (s *Service) Placement(ctx context.Context, workerID string) (tenantID, site string, err error) {
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		var t, st *string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text, site FROM workers WHERE id=$1 AND status='active'`, workerID).Scan(&t, &st); err != nil {
			return err
		}
		tenantID, site = deref(t), deref(st)
		return nil
	})
	return tenantID, site, err
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (s *Service) list(ctx context.Context, tenantID string) ([]Worker, error) {
	var out []Worker
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id,status,tenant_id::text,site,cert_serial,cert_not_after,enrolled_at,renewed_at,last_seen_at,revoked_at,revoked_by
			FROM workers WHERE cell_id=$1 AND ($2='' OR tenant_id::text=$2) ORDER BY id`, s.CellID, tenantID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Worker, error) {
			var w Worker
			return w, r.Scan(&w.ID, &w.Status, &w.TenantID, &w.Site, &w.CertSerial, &w.CertNotAfter, &w.EnrolledAt, &w.RenewedAt, &w.LastSeenAt, &w.RevokedAt, &w.RevokedBy)
		})
		return err
	})
	return out, err
}

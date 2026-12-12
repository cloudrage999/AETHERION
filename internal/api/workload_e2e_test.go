package api_test

// Worker workload identity end to end (CAP-SEC-019): a platform administrator issues a
// single-use enrollment token; the worker generates its own key, enrolls over TLS and gets a
// short-lived client certificate naming it; with AETHER_WORKER_AUTH=mtls the shared token stops
// working and the certificate alone runs jobs; renewal keeps the just-replaced certificate
// valid but not the one before it, and only the current certificate can renew; a certificate
// cannot speak for another worker id; and revocation locks the worker out on its next request.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/worker"
)

func TestWorkerIdentity(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"

	// A TLS listener that asks for (never requires) a workload client certificate.
	pool, err := e.srv.Workload.Pool(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	tts := httptest.NewUnstartedServer(e.srv.Handler())
	tts.TLS = &tls.Config{ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven}
	tts.StartTLS()
	t.Cleanup(tts.Close)
	serverCAs := x509.NewCertPool()
	serverCAs.AddCert(tts.Certificate())

	// ---- enrollment tokens: platform administrators only, bounded lifetime ----
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "admin", "password": "dev-long-password"}, 201)
	dev := e.login("dev@example.test", "dev-long-password")
	e.do("POST", "/api/v1/platform/workers/enrollments", dev, map[string]any{"worker_id": "w-edge-1"}, 403)
	e.do("GET", "/api/v1/platform/workers", dev, nil, 403)
	e.do("POST", "/api/v1/platform/workers/enrollments", tok, map[string]any{"worker_id": "Bad_ID"}, 400)
	e.do("POST", "/api/v1/platform/workers/enrollments", tok, map[string]any{"worker_id": "w-edge-1", "ttl_minutes": 60 * 25}, 400)
	enr := e.do("POST", "/api/v1/platform/workers/enrollments", tok, map[string]any{"worker_id": "w-edge-1", "ttl_minutes": 30}, 201)["enrollment"].(map[string]any)
	enrollTok := enr["token"].(string)
	if !strings.HasPrefix(enrollTok, "aew_") {
		t.Fatalf("enrollment token: %v", enr)
	}
	// The token is stored only as a hash.
	var stored int
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT count(*) FROM worker_enrollments e WHERE strpos(row_to_json(e)::text, $1) > 0`, enrollTok).Scan(&stored)
	}); err != nil || stored != 0 {
		t.Fatalf("enrollment token stored in plaintext: %d %v", stored, err)
	}

	// An expired token is refused (clock moved past its expiry).
	short := e.do("POST", "/api/v1/platform/workers/enrollments", tok, map[string]any{"worker_id": "w-late", "ttl_minutes": 1}, 201)["enrollment"].(map[string]any)["token"].(string)
	e.srv.Workload.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	late := newIdentityWorker(t, tts.URL, "w-late", short, serverCAs)
	if err := late.EnsureIdentity(e.ctx); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired enrollment token accepted: %v", err)
	}
	e.srv.Workload.Now = nil

	// A token is bound to its worker id.
	thief := newIdentityWorker(t, tts.URL, "w-other", enrollTok, serverCAs)
	if err := thief.EnsureIdentity(e.ctx); err == nil || !strings.Contains(err.Error(), "another worker") {
		t.Fatalf("enrollment token used for another worker id: %v", err)
	}

	// ---- enrollment ----
	w := newIdentityWorker(t, tts.URL, "w-edge-1", enrollTok, serverCAs)
	if err := w.EnsureIdentity(e.ctx); err != nil {
		t.Fatal(err)
	}
	leaf, ok := w.Cfg.Identity.Current()
	if !ok || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://aetherion/cell-test/worker/w-edge-1" {
		t.Fatalf("certificate identity: %v", leaf)
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 25*time.Hour {
		t.Fatalf("certificate lives %v", life)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("certificate usage: %v", leaf.ExtKeyUsage)
	}
	if fi, err := os.Stat(filepath.Join(w.Cfg.Identity.Dir, "key.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("worker key permissions: %v %v", fi, err)
	}
	cert1 := readFile(t, filepath.Join(w.Cfg.Identity.Dir, "cert.pem"))
	// The token is single use, also for the same worker.
	again := newIdentityWorker(t, tts.URL, "w-edge-1", enrollTok, serverCAs)
	if err := again.EnsureIdentity(e.ctx); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("enrollment token reused: %v", err)
	}

	// ---- mtls mode: the shared token stops working, the certificate runs jobs ----
	e.srv.Cfg.WorkerAuth = "mtls"
	t.Cleanup(func() { e.srv.Cfg.WorkerAuth = "" })
	if _, err := e.w.Once(e.ctx); err == nil {
		t.Fatal("shared worker token accepted in mtls mode")
	}
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "target", "provider": "postgresql", "discover": true, "secret_ref": ref,
		"config": map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}}, 201)["connection"].(map[string]any)["id"].(string)
	e.w = w
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})
	ws := e.do("GET", "/api/v1/platform/workers", tok, nil, 200)
	if ws["worker_auth"] != "mtls" || !strings.Contains(ws["ca_certificate"].(string), "BEGIN CERTIFICATE") {
		t.Fatalf("workers: %v", ws)
	}
	wk := ws["items"].([]any)[0].(map[string]any)
	if wk["id"] != "w-edge-1" || wk["status"] != "active" || wk["last_seen_at"] == nil {
		t.Fatalf("worker record: %v", wk)
	}

	// A certificate speaks only for its own worker id.
	keyPEM := readFile(t, filepath.Join(w.Cfg.Identity.Dir, "key.pem"))
	if code := claimWith(t, tts.URL, serverCAs, cert1, keyPEM, "w-impostor"); code != 403 {
		t.Fatalf("certificate accepted for another worker id: %d", code)
	}
	// No certificate and no usable token: refused.
	if code := claimWith(t, tts.URL, serverCAs, nil, nil, "w-edge-1"); code != 401 {
		t.Fatalf("anonymous claim: %d", code)
	}

	// ---- renewal ----
	if err := w.RenewIdentity(e.ctx); err != nil {
		t.Fatal(err)
	}
	cert2 := readFile(t, filepath.Join(w.Cfg.Identity.Dir, "cert.pem"))
	if bytes.Equal(cert1, cert2) {
		t.Fatal("renewal returned the same certificate")
	}
	if code := claimWith(t, tts.URL, serverCAs, cert1, keyPEM, "w-edge-1"); code != 204 && code != 200 {
		t.Fatalf("just-replaced certificate refused: %d", code)
	}
	if code := renewWith(t, tts.URL, serverCAs, cert1, keyPEM, w); code != 401 {
		t.Fatalf("superseded certificate renewed itself: %d", code)
	}
	if err := w.RenewIdentity(e.ctx); err != nil {
		t.Fatal(err)
	}
	if code := claimWith(t, tts.URL, serverCAs, cert1, keyPEM, "w-edge-1"); code != 401 {
		t.Fatalf("certificate two renewals old still accepted: %d", code)
	}
	cert3 := readFile(t, filepath.Join(w.Cfg.Identity.Dir, "cert.pem"))
	if code := claimWith(t, tts.URL, serverCAs, cert3, keyPEM, "w-edge-1"); code != 204 && code != 200 {
		t.Fatalf("current certificate refused: %d", code)
	}

	// ---- revocation ----
	e.do("POST", "/api/v1/platform/workers/w-edge-1/revoke", dev, nil, 403)
	e.do("POST", "/api/v1/platform/workers/w-nobody/revoke", tok, nil, 404)
	e.do("POST", "/api/v1/platform/workers/w-edge-1/revoke", tok, nil, 200)
	if code := claimWith(t, tts.URL, serverCAs, cert3, keyPEM, "w-edge-1"); code != 401 {
		t.Fatalf("revoked worker accepted: %d", code)
	}
	if err := w.RenewIdentity(e.ctx); err == nil {
		t.Fatal("revoked worker renewed")
	}
	e.do("POST", "/api/v1/platform/workers/enrollments", tok, map[string]any{"worker_id": "w-edge-1"}, 409)
	ws = e.do("GET", "/api/v1/platform/workers", tok, nil, 200)
	if wk := ws["items"].([]any)[0].(map[string]any); wk["status"] != "revoked" || wk["revoked_by"] == nil {
		t.Fatalf("revoked worker record: %v", wk)
	}
	// Every lifecycle step is recorded.
	var events []string
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(e.ctx, `SELECT action FROM worker_events WHERE worker_id='w-edge-1' ORDER BY at, action`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a string
			_ = rows.Scan(&a)
			events = append(events, a)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if j := strings.Join(events, ","); !strings.Contains(j, "enrollment_created") || !strings.Contains(j, "enrolled") || strings.Count(j, "renewed") != 2 || !strings.Contains(j, "revoked") {
		t.Fatalf("worker events: %s", j)
	}

	// ---- the token mode still works for workers without identities ----
	e.srv.Cfg.WorkerAuth = "mtls+token"
	if code := claimWithToken(t, tts.URL, serverCAs, "test-worker"); code != 204 && code != 200 {
		t.Fatalf("shared token refused in mtls+token mode: %d", code)
	}
}

func newIdentityWorker(t *testing.T, url, id, enroll string, cas *x509.CertPool) *worker.Worker {
	return worker.New(worker.Config{ControlPlane: url, ID: id, Pools: []string{"discovery", "changes"}, Concurrency: 1,
		Identity: &worker.Identity{Dir: t.TempDir(), EnrollToken: enroll, ServerCAs: cas}}, providers.Default(), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func readFile(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tlsClient(t *testing.T, cas *x509.CertPool, certPEM, keyPEM []byte) *http.Client {
	cfg := &tls.Config{RootCAs: cas}
	if certPEM != nil {
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{c}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
}

func post(t *testing.T, c *http.Client, url, wid, token string, body any) int {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aether-Worker-ID", wid)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func claimWith(t *testing.T, url string, cas *x509.CertPool, certPEM, keyPEM []byte, wid string) int {
	return post(t, tlsClient(t, cas, certPEM, keyPEM), url+"/worker/v1/claim", wid, "", map[string]any{"pools": []string{"nothing-here"}})
}

func claimWithToken(t *testing.T, url string, cas *x509.CertPool, wid string) int {
	return post(t, tlsClient(t, cas, nil, nil), url+"/worker/v1/claim", wid, workerTok, map[string]any{"pools": []string{"nothing-here"}})
}

// renewWith asks for renewal presenting the given certificate, with a fresh CSR from the
// worker's key.
func renewWith(t *testing.T, url string, cas *x509.CertPool, certPEM, keyPEM []byte, w *worker.Worker) int {
	csr, err := w.Cfg.Identity.CSR(w.Cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	return post(t, tlsClient(t, cas, certPEM, keyPEM), url+"/worker/v1/renew", w.Cfg.ID, "", map[string]any{"csr": csr})
}

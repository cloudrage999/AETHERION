package main_test

// Encryption in transit for the real binary (CAP-SEC-017): aetherd serves HTTPS itself with
// TLS 1.2 or newer (HTTP/2 negotiated), refuses older protocol versions and plain HTTP on the
// same port, and with AETHER_WORKER_AUTH=mtls a worker reaches it only with a workload
// certificate issued after enrollment.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/platform/db/dbtest"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/worker"
)

func selfSigned(t *testing.T, dir string) (*x509.CertPool, string, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aetherd-test"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	cf, kf := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	_ = os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return pool, cf, kf
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestServesTLS(t *testing.T) {
	url := dbtest.Fresh(t, "tlsbin")
	dir := t.TempDir()
	bin := filepath.Join(dir, "aetherd")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	pool, cf, kf := selfSigned(t, dir)
	addr := freePort(t)
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "AETHER_DATABASE_URL="+url, "AETHER_LISTEN="+addr, "AETHER_TLS_CERT_FILE="+cf, "AETHER_TLS_KEY_FILE="+kf,
		"AETHER_WORKER_AUTH=mtls", "AETHER_WORKER_TOKEN=", "AETHER_MASTER_KEY="+strings.Repeat("ab", 32), "AETHER_BLOB_DIR="+filepath.Join(dir, "blobs"),
		"AETHER_BOOTSTRAP_ADMIN_EMAIL=admin@example.test", "AETHER_BOOTSTRAP_ADMIN_PASSWORD=tls-test-admin-password", "AETHER_BOOTSTRAP_ORG=acme",
		"AETHER_WEB_DIR="+dir, "AETHER_LOG_LEVEL=error")
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	base := "https://" + addr
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}}
	var resp *http.Response
	var err error
	for i := 0; i < 100; i++ {
		if resp, err = client.Get(base + "/readyz"); err == nil && resp.StatusCode == 200 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("readyz over TLS: %v %v\n%s", err, resp, logs.String())
	}
	resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 || resp.ProtoMajor != 2 {
		t.Fatalf("negotiated %x %s", resp.TLS.Version, resp.Proto)
	}

	// TLS 1.1 is refused.
	old := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS11}}}
	if _, err := old.Get(base + "/readyz"); err == nil {
		t.Fatal("TLS 1.1 accepted")
	}
	// Plain HTTP on the TLS port gets no API answer.
	if r, err := http.Get("http://" + addr + "/readyz"); err == nil {
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != 400 || bytes.Contains(b, []byte("ready")) {
			t.Fatalf("plain HTTP answered: %d %s", r.StatusCode, b)
		}
	}

	// Workers: no shared token in mtls mode; enrollment, then a workload certificate.
	post := func(path, tok string, body any) map[string]any {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", base+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&out)
		return out
	}
	sess := post("/api/v1/auth/login", "", map[string]any{"email": "admin@example.test", "password": "tls-test-admin-password"})["token"].(string)
	enr := post("/api/v1/platform/workers/enrollments", sess, map[string]any{"worker_id": "w-bin-1"})["enrollment"].(map[string]any)["token"].(string)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	anon := worker.New(worker.Config{ControlPlane: base, ID: "w-bin-1", Pools: []string{"discovery"}, Concurrency: 1,
		Identity: &worker.Identity{Dir: t.TempDir(), ServerCAs: pool}}, providers.Default(), log)
	if _, err := anon.Once(context.Background()); err == nil {
		t.Fatal("worker without a certificate accepted")
	}
	w := worker.New(worker.Config{ControlPlane: base, ID: "w-bin-1", Pools: []string{"discovery"}, Concurrency: 1,
		Identity: &worker.Identity{Dir: t.TempDir(), EnrollToken: enr, ServerCAs: pool}}, providers.Default(), log)
	if err := w.EnsureIdentity(context.Background()); err != nil {
		t.Fatalf("enroll: %v\n%s", err, logs.String())
	}
	if _, err := w.Once(context.Background()); err != nil {
		t.Fatalf("mTLS worker refused by the binary: %v", err)
	}
}

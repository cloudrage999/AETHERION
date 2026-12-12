package worker

// Workload identity on the worker side (CAP-SEC-019). The worker generates its own key, which
// never leaves its identity directory, enrolls once with a single-use token, and renews its
// short-lived client certificate over mutual TLS when two thirds of its lifetime has passed.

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
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Identity holds the worker's key and current certificate.
type Identity struct {
	Dir         string // holds key.pem (0600) and cert.pem
	EnrollToken string // used only when there is no usable certificate
	ServerCAs   *x509.CertPool

	mu   sync.RWMutex
	cert *tls.Certificate
	leaf *x509.Certificate
}

func (id *Identity) keyPath() string  { return filepath.Join(id.Dir, "key.pem") }
func (id *Identity) certPath() string { return filepath.Join(id.Dir, "cert.pem") }

func (id *Identity) key() (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(id.keyPath()); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("worker key is unreadable")
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	if err := os.MkdirAll(id.Dir, 0o700); err != nil {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(id.keyPath(), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

func (id *Identity) load() {
	c, err := tls.LoadX509KeyPair(id.certPath(), id.keyPath())
	if err != nil {
		return
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return
	}
	id.mu.Lock()
	id.cert, id.leaf = &c, leaf
	id.mu.Unlock()
}

// Current returns the certificate's expiry, or zero without one.
func (id *Identity) Current() (*x509.Certificate, bool) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.leaf, id.leaf != nil && time.Now().Before(id.leaf.NotAfter)
}

func (id *Identity) clientCert(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	if id.cert == nil {
		return &tls.Certificate{}, nil // no certificate yet: the server falls back to other auth
	}
	return id.cert, nil
}

// Transport is an HTTP transport presenting the worker certificate.
func (id *Identity) Transport() *http.Transport {
	return &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: id.ServerCAs, GetClientCertificate: id.clientCert}}
}

// CSR is a certificate request for the worker key, which it creates on first use.
func (id *Identity) CSR(workerID string) (string, error) {
	k, err := id.key()
	if err != nil {
		return "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: workerID}}, k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func (id *Identity) store(certPEM string) error {
	tmp := id.certPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(certPEM), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, id.certPath()); err != nil {
		return err
	}
	id.load()
	if _, ok := id.Current(); !ok {
		return errors.New("the control plane returned an unusable certificate")
	}
	return nil
}

// post sends JSON to the control plane with the worker's TLS identity.
func (w *Worker) identityPost(ctx context.Context, path string, body, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.Cfg.ControlPlane, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aether-Worker-ID", w.Cfg.ID)
	resp, err := w.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return &apiError{resp.StatusCode, string(data)}
	}
	return json.Unmarshal(data, out)
}

// EnsureIdentity makes sure the worker holds a certificate that is not due for renewal: it
// renews a current one over mTLS, or enrolls with the enrollment token when there is none.
func (w *Worker) EnsureIdentity(ctx context.Context) error { return w.ensureIdentity(ctx, false) }

// RenewIdentity renews the current certificate now, whatever its remaining lifetime.
func (w *Worker) RenewIdentity(ctx context.Context) error { return w.ensureIdentity(ctx, true) }

func (w *Worker) ensureIdentity(ctx context.Context, force bool) error {
	id := w.Cfg.Identity
	if id == nil {
		return nil
	}
	if _, ok := id.Current(); !ok {
		id.load()
	}
	leaf, ok := id.Current()
	if ok && !force && time.Until(leaf.NotAfter) > leaf.NotAfter.Sub(leaf.NotBefore)/3 {
		return nil
	}
	csr, err := id.CSR(w.Cfg.ID)
	if err != nil {
		return err
	}
	var out struct {
		Cert string `json:"certificate"`
	}
	if ok {
		if err := w.identityPost(ctx, "/worker/v1/renew", map[string]any{"csr": csr}, &out); err != nil {
			return fmt.Errorf("renew workload certificate: %w", err)
		}
		w.Log.Info("workload certificate renewed")
	} else {
		if id.EnrollToken == "" {
			return errors.New("no usable workload certificate and no enrollment token (AETHER_WORKER_ENROLL_TOKEN)")
		}
		if err := w.identityPost(ctx, "/worker/v1/enroll", map[string]any{"token": id.EnrollToken, "worker_id": w.Cfg.ID, "csr": csr}, &out); err != nil {
			return fmt.Errorf("enroll worker: %w", err)
		}
		w.Log.Info("worker enrolled")
	}
	if err := id.store(out.Cert); err != nil {
		return err
	}
	// TLS presents the client certificate at handshake time: drop pooled connections so the
	// next request uses the new certificate.
	w.HTTP.CloseIdleConnections()
	return nil
}

// RunIdentity keeps the certificate fresh until ctx ends.
func (w *Worker) RunIdentity(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := w.EnsureIdentity(ctx); err != nil {
				w.Log.Error("workload identity", "err", err)
			}
		}
	}
}

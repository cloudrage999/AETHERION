package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aetherion/aetherion/internal/remote"
)

// fakeGuacamole answers like Guacamole's REST API with the JSON auth extension: it decrypts
// and verifies the payload with the shared key, issues a token, and logs tokens out.
type fakeGuacamole struct {
	mu       sync.Mutex
	key      []byte
	payloads []*remote.GuacPayload
	tokens   map[string]bool
	logouts  []string
}

func (g *fakeGuacamole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case r.Method == "POST" && r.URL.Path == "/api/tokens":
		_ = r.ParseForm()
		p, err := remote.DecryptGuacPayload(g.key, r.PostForm.Get("data"))
		if err != nil || p.Expires < time.Now().UnixMilli() {
			w.WriteHeader(403)
			return
		}
		g.payloads = append(g.payloads, p)
		tok := fmt.Sprintf("GUACTOKEN%02d", len(g.payloads))
		g.tokens[tok] = true
		_ = json.NewEncoder(w).Encode(map[string]any{"authToken": tok, "username": p.Username, "dataSource": "json"})
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/api/tokens/"):
		tok := strings.TrimPrefix(r.URL.Path, "/api/tokens/")
		delete(g.tokens, tok)
		g.logouts = append(g.logouts, tok)
		w.WriteHeader(204)
	default:
		w.WriteHeader(404)
	}
}

// sshTarget is a real SSH server (golang.org/x/crypto/ssh) that trusts the organization's CA
// the way sshd does with TrustedUserCAKeys and RevokedKeys.
func sshTarget(t *testing.T, caLine string, revoked func() string) string {
	ca, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caLine))
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(ca.Marshal()) },
		IsRevoked: func(c *ssh.Certificate) bool {
			return strings.Contains(revoked(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.Key))))
		},
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: checker.Authenticate}
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hk)
	cfg.AddHostKey(hs)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, _ := nc.Accept()
					go func() {
						for req := range creqs {
							if req.Type == "exec" {
								_ = req.Reply(true, nil)
								_, _ = ch.Write([]byte("hello " + sc.User()))
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{0}))
								ch.Close()
							}
						}
					}()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func (e *env) rawText(method, path, token string) []byte {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		e.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
	}
	return b
}

func sshRun(addr, user string, signer ssh.Signer) (string, error) {
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		return "", err
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	out, err := s.Output("whoami")
	return string(out), err
}

// TestRemoteOps covers the target inventory, gateways, just-in-time access with separation of
// duties, SSH certificates accepted by a real SSH server, Guacamole-brokered RDP with the
// credential encrypted for the gateway only, recording, revocation, expiry and evidence.
func TestRemoteOps(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "developer", "password": "developer-long-password"}, 201)
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr@example.test", "display_name": "Approver", "role": "approver", "password": "approver-long-password"}, 201)
	dtok := e.login("dev@example.test", "developer-long-password")
	atok := e.login("appr@example.test", "approver-long-password")

	// The organization's SSH CA and a real SSH server that trusts it.
	ca := e.do("GET", o+"/remote/ssh-ca", dtok, nil, 200)
	if !strings.HasPrefix(ca["public_key"].(string), "ssh-ed25519 ") || !strings.Contains(ca["sshd_config"].(string), "TrustedUserCAKeys") {
		t.Fatalf("ca: %v", ca)
	}
	revoked := func() string {
		return string(e.rawText("GET", o+"/remote/ssh-ca/revoked-keys", tok))
	}
	addr := sshTarget(t, ca["public_key"].(string), revoked)
	host, port, _ := net.SplitHostPort(addr)

	// Gateway and targets.
	key := "0123456789abcdef0123456789abcdef"
	guac := &fakeGuacamole{key: []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}, tokens: map[string]bool{}}
	gts := httptest.NewServer(guac)
	defer gts.Close()
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "guac-key", "value": key}, 201)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "win-admin", "value": "Rdp-Pa55-Secret!"}, 201)
	e.do("POST", o+"/remote/gateways", dtok, map[string]any{"name": "guac", "url": gts.URL, "key_ref": "local:guac-key"}, 403)
	e.do("POST", o+"/remote/gateways", tok, map[string]any{"name": "guac", "url": "ftp://x", "key_ref": "local:guac-key"}, 400)
	gw := m(e.do("POST", o+"/remote/gateways", tok, map[string]any{"name": "guac", "url": gts.URL, "key_ref": "local:guac-key", "recording_path": "/var/lib/guacamole/recordings"}, 201)["gateway"])["id"].(string)

	var portN int
	fmt.Sscan(port, &portN)
	e.do("POST", o+"/remote/targets", tok, map[string]any{"name": "bad", "protocol": "ssh", "host": host, "username": "deploy", "record": true}, 400)
	e.do("POST", o+"/remote/targets", tok, map[string]any{"name": "bad", "protocol": "rdp", "host": "10.0.0.5"}, 400)
	e.do("POST", o+"/remote/targets", tok, map[string]any{"name": "bad", "protocol": "ssh", "host": "a b"}, 400)
	build := m(e.do("POST", o+"/remote/targets", tok, map[string]any{"name": "build-01", "protocol": "ssh", "host": host, "port": portN, "username": "deploy", "require_approval": false, "max_minutes": 30, "labels": map[string]string{"pool": "ci"}}, 201)["target"])
	if build["credential_mode"] != "ssh_ca" || build["require_approval"] != false {
		t.Fatalf("build target: %v", build)
	}
	win := m(e.do("POST", o+"/remote/targets", tok, map[string]any{"name": "db-win", "protocol": "rdp", "host": "10.0.0.5", "username": "Administrator", "tier": "production",
		"require_approval": false, "gateway_id": gw, "secret_ref": "local:win-admin", "record": true, "max_minutes": 120}, 201)["target"])
	if win["require_approval"] != true || win["port"].(float64) != 3389 {
		t.Fatalf("production targets always need approval: %v", win)
	}
	if n := len(list(e.do("GET", o+"/remote/targets?q=db-", dtok, nil, 200)["items"])); n != 1 {
		t.Fatalf("target search: %d", n)
	}

	// Direct SSH: no approval needed for this development host.
	e.do("POST", o+"/remote/access-requests", dtok, map[string]any{"target_id": build["id"], "reason": "short"}, 400)
	e.do("POST", o+"/remote/access-requests", dtok, map[string]any{"target_id": build["id"], "reason": "debug flaky CI runner disk", "minutes": 600}, 400)
	g1 := m(e.do("POST", o+"/remote/access-requests", dtok, map[string]any{"target_id": build["id"], "reason": "debug flaky CI runner disk", "minutes": 20}, 201)["request"])
	if g1["status"] != "approved" || g1["decided_by"] != "policy:no-approval-required" {
		t.Fatalf("auto approval: %v", g1)
	}
	e.do("POST", o+"/remote/access-requests", dtok, map[string]any{"target_id": build["id"], "reason": "debug flaky CI runner disk"}, 409)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	pubLine := string(ssh.MarshalAuthorizedKey(sp))
	e.do("POST", o+"/remote/sessions", dtok, map[string]any{"grant_id": g1["id"], "public_key": "not a key"}, 400)
	e.do("POST", o+"/remote/sessions", atok, map[string]any{"grant_id": g1["id"], "public_key": pubLine}, 403) // approver lacks remote:request
	l1 := e.do("POST", o+"/remote/sessions", dtok, map[string]any{"grant_id": g1["id"], "public_key": pubLine}, 201)
	certPK, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l1["certificate"].(string)))
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	cert := certPK.(*ssh.Certificate)
	if cert.ValidPrincipals[0] != "deploy" || cert.CertType != ssh.UserCert || time.Unix(int64(cert.ValidBefore), 0).After(time.Now().Add(21*time.Minute)) {
		t.Fatalf("cert: %+v", cert)
	}
	keySigner, _ := ssh.NewSignerFromKey(priv)
	certSigner, _ := ssh.NewCertSigner(cert, keySigner)
	if out, err := sshRun(addr, "deploy", certSigner); err != nil || out != "hello deploy" {
		t.Fatalf("ssh with certificate: %q %v", out, err)
	}
	if _, err := sshRun(addr, "root", certSigner); err == nil {
		t.Fatal("certificate must only work for its principal")
	}
	if _, err := sshRun(addr, "deploy", keySigner); err == nil {
		t.Fatal("the bare key must not be accepted")
	}
	s1 := m(l1["session"])

	// Production RDP through the gateway needs someone else's approval.
	g2 := m(e.do("POST", o+"/remote/access-requests", dtok, map[string]any{"target_id": win["id"], "reason": "rotate the SQL Server certificate", "minutes": 45}, 201)["request"])
	if g2["status"] != "pending" {
		t.Fatalf("production request: %v", g2)
	}
	e.do("POST", o+"/remote/sessions", dtok, map[string]any{"grant_id": g2["id"]}, 409)
	e.do("POST", o+"/remote/access-requests/"+g2["id"].(string)+"/approve", dtok, map[string]any{}, 403)
	if n := len(list(e.do("GET", o+"/remote/access-requests?status=pending", atok, nil, 200)["items"])); n != 1 {
		t.Fatalf("pending: %d", n)
	}
	g2 = m(e.do("POST", o+"/remote/access-requests/"+g2["id"].(string)+"/approve", atok, map[string]any{"note": "change CHG-1042"}, 200)["request"])
	if g2["status"] != "approved" || g2["decided_by"] == nil {
		t.Fatalf("approved: %v", g2)
	}
	e.do("POST", o+"/remote/access-requests/"+g2["id"].(string)+"/approve", atok, map[string]any{}, 409)
	l2 := e.raw("POST", o+"/remote/sessions", dtok, []byte(fmt.Sprintf(`{"grant_id":%q}`, g2["id"])), nil, 201)
	raw, _ := json.Marshal(l2)
	if strings.Contains(string(raw), "Rdp-Pa55-Secret!") {
		t.Fatal("credential leaked to the browser")
	}
	u := l2["url"].(string)
	if !strings.HasPrefix(u, gts.URL+"/#/client/") || !strings.Contains(u, "token=GUACTOKEN01") {
		t.Fatalf("launch url: %s", u)
	}
	s2 := m(l2["session"])
	guac.mu.Lock()
	p := guac.payloads[0]
	guac.mu.Unlock()
	var conn remote.GuacConnection
	for _, c := range p.Connections {
		conn = c
	}
	if conn.Protocol != "rdp" || conn.Parameters["password"] != "Rdp-Pa55-Secret!" || conn.Parameters["hostname"] != "10.0.0.5" || conn.Parameters["recording-name"] != s2["id"] || p.Username != "dev@example.test" {
		t.Fatalf("guacamole payload: %+v", p)
	}
	if s2["recording"] != "/var/lib/guacamole/recordings/"+s2["id"].(string) {
		t.Fatalf("recording: %v", s2)
	}

	// Revocation drops the gateway session and blocks the SSH key.
	e.do("POST", o+"/remote/sessions/"+s2["id"].(string)+"/revoke", dtok, map[string]any{"reason": "x"}, 403)
	e.do("POST", o+"/remote/sessions/"+s2["id"].(string)+"/revoke", atok, map[string]any{"reason": ""}, 400)
	r2 := m(e.do("POST", o+"/remote/sessions/"+s2["id"].(string)+"/revoke", atok, map[string]any{"reason": "maintenance window closed"}, 200)["session"])
	guac.mu.Lock()
	logged := strings.Join(guac.logouts, ",")
	guac.mu.Unlock()
	if r2["status"] != "revoked" || r2["evidence_id"] == nil || logged != "GUACTOKEN01" {
		t.Fatalf("revoked rdp: %v logouts=%s", r2, logged)
	}
	e.do("POST", o+"/remote/sessions/"+s1["id"].(string)+"/revoke", atok, map[string]any{"reason": "suspicious commands on runner"}, 200)
	if !strings.Contains(revoked(), strings.TrimSpace(pubLine)) {
		t.Fatal("revoked key not listed")
	}
	if _, err := sshRun(addr, "deploy", certSigner); err == nil {
		t.Fatal("revoked certificate must be refused")
	}
	e.do("POST", o+"/remote/sessions/"+s1["id"].(string)+"/close", dtok, nil, 409)

	// A new session on the same grant gets a new certificate; the user closes it.
	pub3, _, _ := ed25519.GenerateKey(rand.Reader)
	sp3, _ := ssh.NewPublicKey(pub3)
	s3 := m(e.do("POST", o+"/remote/sessions", dtok, map[string]any{"grant_id": g1["id"], "public_key": string(ssh.MarshalAuthorizedKey(sp3))}, 201)["session"])
	if s3["cert_serial"].(float64) <= s1["cert_serial"].(float64) {
		t.Fatal("certificate serials must increase")
	}
	e.do("POST", o+"/remote/sessions/"+s3["id"].(string)+"/close", atok, nil, 403)
	if x := m(e.do("POST", o+"/remote/sessions/"+s3["id"].(string)+"/close", dtok, nil, 200)["session"]); x["status"] != "closed" {
		t.Fatalf("close: %v", x)
	}

	// Revoking the grant ends its access; a fresh request then expires with time.
	e.do("POST", o+"/remote/access-requests/"+g1["id"].(string)+"/revoke", atok, map[string]any{"reason": "investigation done"}, 200)
	e.do("POST", o+"/remote/sessions", dtok, map[string]any{"grant_id": g1["id"], "public_key": pubLine}, 409)
	g4 := m(e.do("POST", o+"/remote/access-requests", dtok, map[string]any{"target_id": build["id"], "reason": "second look at runner disk", "minutes": 10}, 201)["request"])
	s4 := m(e.do("POST", o+"/remote/sessions", dtok, map[string]any{"grant_id": g4["id"], "public_key": pubLine}, 201)["session"])
	pend := m(e.do("POST", o+"/remote/access-requests", tok, map[string]any{"target_id": win["id"], "reason": "check the event log for errors"}, 201)["request"])
	e.srv.Remote.Now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	n, err := e.srv.Remote.Tick(e.ctx)
	e.srv.Remote.Now = nil
	if err != nil || n != 4 { // session s4; grants g2, g4 and the pending request
		t.Fatalf("tick: %d %v", n, err)
	}
	if x := m(e.do("GET", o+"/remote/sessions/"+s4["id"].(string), tok, nil, 200)["session"]); x["status"] != "expired" || x["evidence_id"] == nil {
		t.Fatalf("expired session: %v", x)
	}
	for _, id := range []string{g4["id"].(string), pend["id"].(string)} {
		found := false
		for _, it := range list(e.do("GET", o+"/remote/access-requests?status=expired", tok, nil, 200)["items"]) {
			found = found || m(it)["id"] == id
		}
		if !found {
			t.Fatalf("grant %s should have expired", id)
		}
	}
	if n := len(list(e.do("GET", o+"/remote/sessions?mine=true", dtok, nil, 200)["items"])); n != 4 {
		t.Fatalf("my sessions: %d", n)
	}
	// VNC through the gateway with no stored credential.
	vnc := m(e.do("POST", o+"/remote/targets", tok, map[string]any{"name": "lab-vnc", "protocol": "vnc", "host": "10.0.0.9", "gateway_id": gw, "credential_mode": "none", "require_approval": false}, 201)["target"])
	gv := m(e.do("POST", o+"/remote/access-requests", dtok, map[string]any{"target_id": vnc["id"], "reason": "check the lab kiosk display"}, 201)["request"])
	lv := e.do("POST", o+"/remote/sessions", dtok, map[string]any{"grant_id": gv["id"]}, 201)
	guac.mu.Lock()
	pv := guac.payloads[len(guac.payloads)-1]
	guac.mu.Unlock()
	for _, c := range pv.Connections {
		if c.Protocol != "vnc" || c.Parameters["port"] != "5900" || c.Parameters["password"] != "" {
			t.Fatalf("vnc payload: %+v", c)
		}
	}
	if !strings.Contains(lv["url"].(string), "/#/client/") {
		t.Fatalf("vnc url: %v", lv)
	}
	e.do("DELETE", o+"/remote/targets/"+vnc["id"].(string), tok, nil, 409) // active session
	e.do("DELETE", o+"/remote/targets/"+build["id"].(string), tok, nil, 200)
	for _, a := range []string{"remote.access_approved", "remote.session_started", "remote.session_revoked", "remote.session_expired"} {
		if lastAuditSeqAction(e, tok, a) == 0 {
			t.Fatalf("%s not audited", a)
		}
	}
}

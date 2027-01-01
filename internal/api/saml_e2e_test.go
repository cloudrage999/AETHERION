package api_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/logger"
)

// testIdP is a real SAML 2.0 identity provider (crewjam/saml's IdentityProvider): it parses the
// AuthnRequest, looks up the SP by its metadata, and answers with a signed Response through the
// HTTP-POST binding, exactly as a browser would receive it.
type testIdP struct {
	mu      sync.Mutex
	srv     *httptest.Server
	idp     *saml.IdentityProvider
	spMeta  func() []byte
	session *saml.Session
}

func newTestIdP(t *testing.T, spMeta func() []byte) *testIdP {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-idp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	p := &testIdP{spMeta: spMeta}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.idp.ServeSSO(w, r)
	}))
	t.Cleanup(p.srv.Close)
	base, _ := url.Parse(p.srv.URL)
	p.idp = &saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *base.JoinPath("metadata"), SSOURL: *base.JoinPath("sso"),
		ServiceProviderProvider: p, SessionProvider: p, Logger: logger.DefaultLogger}
	return p
}

func (p *testIdP) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	md := &saml.EntityDescriptor{}
	if err := xml.Unmarshal(p.spMeta(), md); err != nil {
		return nil, err
	}
	if md.EntityID != id {
		return nil, io.EOF
	}
	return md, nil
}

func (p *testIdP) GetSession(_ http.ResponseWriter, _ *http.Request, _ *saml.IdpAuthnRequest) *saml.Session {
	s := *p.session
	s.ID, s.CreateTime, s.ExpireTime, s.Index = "sess-"+s.NameID, time.Now(), time.Now().Add(time.Hour), "1"
	return &s
}

func (p *testIdP) metadata(t *testing.T) string {
	b, err := xml.MarshalIndent(p.idp.Metadata(), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var formValue = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

func (e *env) samlPost(org string, f url.Values) string {
	e.t.Helper()
	resp, err := noFollow.PostForm(e.ts.URL+"/api/v1/auth/saml/"+org+"/acs", f)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("ACS: %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// TestSAMLSSO covers SAML 2.0 SP-initiated sign-in against a real SAML IdP implementation:
// metadata exchange, signed assertions, attribute and group-to-role mapping, JIT provisioning,
// and refusal of forged, re-signed, replayed, unsolicited and out-of-policy responses.
func TestSAMLSSO(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	spMeta := func() []byte {
		resp, err := http.Get(e.ts.URL + "/api/v1/auth/saml/acme/metadata")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return b
	}
	idp := newTestIdP(t, spMeta)
	// The rogue IdP claims the real IdP's identity and URLs but signs with its own key.
	rogue := newTestIdP(t, spMeta)
	rogue.idp.MetadataURL, rogue.idp.SSOURL = idp.idp.MetadataURL, idp.idp.SSOURL

	e.do("GET", o+"/sso/saml", tok, nil, 404)
	e.do("PUT", o+"/sso/saml", tok, map[string]any{"idp_metadata": "<not-xml"}, 400)
	e.do("PUT", o+"/sso/saml", tok, map[string]any{"idp_metadata": idp.metadata(t), "group_roles": map[string]string{"g": "owner"}}, 400)
	cfg := map[string]any{"idp_metadata": idp.metadata(t), "groups_attribute": "eduPersonAffiliation",
		"group_roles": map[string]string{"platform-admins": "admin", "devs": "developer"}, "allowed_domains": []string{"example.test"}}
	put := e.do("PUT", o+"/sso/saml", tok, cfg, 200)
	sp := m(put["service_provider"])
	if !strings.HasSuffix(sp["acs_url"].(string), "/api/v1/auth/saml/acme/acs") || m(put["saml"])["idp_entity_id"] != idp.idp.MetadataURL.String() {
		t.Fatalf("put: %v", put)
	}
	if md := string(spMeta()); !strings.Contains(md, "AssertionConsumerService") || !strings.Contains(md, sp["acs_url"].(string)) {
		t.Fatalf("sp metadata: %s", md)
	}

	// Carol is in devs and is created on first sign-in.
	idp.session = &saml.Session{NameID: "carol@example.test", UserEmail: "carol@example.test", UserCommonName: "Carol", Groups: []string{"devs", "other"}}
	f := idp.samlLogin(e, "/environments")
	loc := e.samlPost("acme", f)
	if !strings.HasPrefix(loc, "/environments?sso_code=") {
		t.Fatalf("console redirect: %s", loc)
	}
	ex := e.exchange(noFollow, strings.TrimPrefix(loc, "/environments?sso_code="), 200)
	ctok := ex["token"].(string)
	if m(ex["user"])["email"] != "carol@example.test" || m(ex["user"])["display_name"] != "Carol" {
		t.Fatalf("exchange: %v", ex)
	}
	e.do("GET", o+"/environments", ctok, nil, 200)
	members := e.do("GET", o+"/members", tok, nil, 200)["items"].([]any)
	role := ""
	for _, it := range members {
		if m(it)["email"] == "carol@example.test" {
			role = m(it)["role"].(string)
		}
	}
	if role != "developer" {
		t.Fatalf("carol's role: %q", role)
	}

	refused := func(loc, why string) {
		t.Helper()
		msg, _ := url.QueryUnescape(strings.TrimPrefix(loc, "/login?sso_error="))
		if !strings.HasPrefix(loc, "/login?sso_error=") || !strings.Contains(msg, why) {
			t.Fatalf("expected refusal mentioning %q, got %s", why, loc)
		}
	}
	// The same POST again: the RelayState is single-use.
	refused(e.samlPost("acme", f), "already used")
	// Out of policy.
	idp.session = &saml.Session{NameID: "bob@example.test", UserEmail: "bob@example.test", Groups: []string{"sales"}}
	refused(e.samlPost("acme", idp.samlLogin(e, "/")), "none of your groups")
	idp.session = &saml.Session{NameID: "eve@evil.test", UserEmail: "eve@evil.test", Groups: []string{"devs"}}
	refused(e.samlPost("acme", idp.samlLogin(e, "/")), "domain is not allowed")
	// A response signed by an IdP that is not configured.
	rogue.session = &saml.Session{NameID: "carol@example.test", UserEmail: "carol@example.test", Groups: []string{"platform-admins"}}
	refused(e.samlPost("acme", rogue.samlLogin(e, "/")), "rejected")
	// A tampered assertion (group changed after signing).
	idp.session = &saml.Session{NameID: "carol@example.test", UserEmail: "carol@example.test", Groups: []string{"devs"}}
	f = idp.samlLogin(e, "/")
	raw, _ := base64.StdEncoding.DecodeString(f.Get("SAMLResponse"))
	f.Set("SAMLResponse", base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), ">devs<", ">platform-admins<", 1))))
	refused(e.samlPost("acme", f), "rejected")
	// Unsolicited (IdP-initiated) responses are refused.
	f = idp.samlLogin(e, "/")
	f.Del("RelayState")
	refused(e.samlPost("acme", f), "IdP-initiated")
	// A forged RelayState is refused.
	f = idp.samlLogin(e, "/")
	f.Set("RelayState", "forged")
	refused(e.samlPost("acme", f), "already used")
	// Role sync and open-redirect protection.
	idp.session = &saml.Session{NameID: "carol@example.test", UserEmail: "carol@example.test", Groups: []string{"platform-admins"}}
	if loc := e.samlPost("acme", idp.samlLogin(e, "//evil.test/x")); !strings.HasPrefix(loc, "/?sso_code=") {
		t.Fatalf("redirect not sanitized: %s", loc)
	}
	for _, it := range e.do("GET", o+"/members", tok, nil, 200)["items"].([]any) {
		if m(it)["email"] == "carol@example.test" && m(it)["role"] != "admin" {
			t.Fatalf("role sync: %v", it)
		}
	}
	// Disabled: sign-in refused at start.
	cfg["enabled"] = false
	e.do("PUT", o+"/sso/saml", tok, cfg, 200)
	e.raw("GET", "/api/v1/auth/saml/acme/start", "", nil, nil, 403)
	// Audit trail records success and refusals; the signing certificate is not echoed.
	got := e.do("GET", o+"/audit?action=auth.sso_login", tok, nil, 200)
	ok, denied := 0, 0
	for _, it := range got["items"].([]any) {
		if strings.Contains(toJSON(it), `"saml"`) && m(it)["outcome"] == "success" {
			ok++
		}
		if m(it)["target"] == "idp:saml" && m(it)["outcome"] == "denied" {
			denied++
		}
	}
	if ok < 2 || denied < 4 {
		t.Fatalf("audit: %d successes, %d refusals", ok, denied)
	}
	e.do("DELETE", o+"/sso/saml", tok, nil, 200)
	e.do("GET", o+"/sso/saml", tok, nil, 404)
}

func (p *testIdP) samlLogin(e *env, redirect string) url.Values {
	return p.samlLoginTo(e, "acme", redirect)
}

func (p *testIdP) samlLoginTo(e *env, org, redirect string) url.Values {
	p.mu.Lock()
	sess := p.session
	p.mu.Unlock()
	if sess == nil {
		e.t.Fatal("no IdP session")
	}
	// The SP sends the browser to whichever IdP is configured; point a rogue IdP at its own SSO
	// URL by replaying the SAMLRequest there.
	idpURL := location(e.t, e.ts.URL+"/api/v1/auth/saml/"+org+"/start?redirect="+url.QueryEscape(redirect))
	u, _ := url.Parse(idpURL)
	resp, err := http.Get(p.srv.URL + "/sso?" + u.RawQuery)
	if err != nil {
		e.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	f := url.Values{}
	for _, m := range formValue.FindAllStringSubmatch(string(body), -1) {
		f.Set(m[1], html.UnescapeString(m[2]))
	}
	if f.Get("SAMLResponse") == "" {
		e.t.Fatalf("IdP did not answer with a SAML response (%d): %s", resp.StatusCode, body)
	}
	return f
}

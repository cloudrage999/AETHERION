package api_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKeycloak behaves like a Keycloak realm for the authorization code flow with PKCE:
// discovery, JWKS, an authorize endpoint that issues a code for a preset user, and a token
// endpoint that checks the client secret and the code verifier and returns an RS256 ID token.
type fakeKeycloak struct {
	mu       sync.Mutex
	srv      *httptest.Server
	key      *rsa.PrivateKey
	rogue    *rsa.PrivateKey
	user     map[string]any // claims for the next sign-in
	signWith *rsa.PrivateKey
	codes    map[string]map[string]string
}

func (k *fakeKeycloak) issuer() string { return k.srv.URL + "/realms/acme" }

func (k *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch r.URL.Path {
	case "/realms/acme/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": k.issuer(), "authorization_endpoint": k.issuer() + "/protocol/openid-connect/auth",
			"token_endpoint": k.issuer() + "/protocol/openid-connect/token", "jwks_uri": k.issuer() + "/protocol/openid-connect/certs"})
	case "/realms/acme/protocol/openid-connect/certs":
		n := base64.RawURLEncoding.EncodeToString(k.key.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.key.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": n, "e": e}}})
	case "/realms/acme/protocol/openid-connect/auth":
		q := r.URL.Query()
		code := "code-" + q.Get("state")[:8]
		k.codes[code] = map[string]string{"nonce": q.Get("nonce"), "challenge": q.Get("code_challenge"), "redirect": q.Get("redirect_uri"), "client": q.Get("client_id")}
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	case "/realms/acme/protocol/openid-connect/token":
		_ = r.ParseForm()
		id, sec, _ := r.BasicAuth()
		c, ok := k.codes[r.PostForm.Get("code")]
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || id != "aetherion" || sec != "oidc-client-secret" || base64.RawURLEncoding.EncodeToString(sum[:]) != c["challenge"] || r.PostForm.Get("redirect_uri") != c["redirect"] {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant", "error_description": "Code not valid"})
			return
		}
		delete(k.codes, r.PostForm.Get("code"))
		claims := map[string]any{"iss": k.issuer(), "aud": "aetherion", "azp": "aetherion", "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": c["nonce"]}
		for kk, v := range k.user {
			claims[kk] = v
		}
		h, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"})
		p, _ := json.Marshal(claims)
		in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
		d := sha256.Sum256([]byte(in))
		signer := k.key
		if k.signWith != nil {
			signer = k.signWith
		}
		sig, _ := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, d[:])
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": in + "." + base64.RawURLEncoding.EncodeToString(sig)})
	default:
		w.WriteHeader(404)
	}
}

// noFollow is one browser: it keeps cookies and shows every redirect.
var noFollow = &http.Client{Jar: newJar(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func newJar() http.CookieJar {
	j, _ := cookiejar.New(nil)
	return j
}

// exchange trades a one-time code for a session in a browser.
func (e *env) exchange(c *http.Client, code string, want int) map[string]any {
	e.t.Helper()
	b, _ := json.Marshal(map[string]any{"code": code})
	resp, err := c.Post(e.ts.URL+"/api/v1/auth/oidc/exchange", "application/json", bytes.NewReader(b))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != want {
		e.t.Fatalf("exchange: status %d, want %d: %v", resp.StatusCode, want, out)
	}
	return out
}

func location(t *testing.T, u string) string {
	t.Helper()
	resp, err := noFollow.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("GET %s: %d, want 302", u, resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// sso runs the browser side of a sign-in and returns where the console is sent.
func (e *env) sso(redirect string) string {
	start := location(e.t, e.ts.URL+"/api/v1/auth/oidc/acme/start?redirect="+url.QueryEscape(redirect))
	cb := location(e.t, start) // the identity provider redirects back to the callback
	return location(e.t, cb)
}

// scimBase puts a path under acme unless it names an organization itself.
func scimBase(path string) string {
	if strings.HasPrefix(path, "/scim/") {
		return path
	}
	return "/scim/v2/acme" + path
}

func scimReq(e *env, method, path, token string, body any, want int) map[string]any {
	e.t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	out := e.raw(method, scimBase(path), token, b, map[string]string{"Content-Type": "application/scim+json"}, want)
	return out
}

// TestIdentityFederation covers OIDC sign-in against a Keycloak-shaped provider (PKCE,
// signature, nonce, group-to-role mapping, domain and verification checks, one-time codes)
// and SCIM 2.0 provisioning with groups driving roles and deactivation revoking access.
func TestIdentityFederation(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	rogue, _ := rsa.GenerateKey(rand.Reader, 2048)
	kc := &fakeKeycloak{key: key, rogue: rogue, codes: map[string]map[string]string{}}
	kc.srv = httptest.NewServer(kc)
	defer kc.srv.Close()
	role := func(email string) string {
		for _, it := range list(e.do("GET", o+"/members", tok, nil, 200)["items"]) {
			if m(it)["email"] == email {
				return m(it)["role"].(string)
			}
		}
		return ""
	}

	e.do("GET", o+"/sso", tok, nil, 404)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "oidc-secret", "value": "oidc-client-secret"}, 201)
	cfg := map[string]any{"issuer": kc.issuer(), "client_id": "aetherion", "client_secret_ref": "local:oidc-secret",
		"group_roles": map[string]string{"platform-admins": "admin", "devs": "developer"}, "default_role": "", "allowed_domains": []string{"example.test"}}
	e.do("PUT", o+"/sso", tok, map[string]any{"issuer": "http://idp.example.com", "client_id": "x", "client_secret_ref": "local:oidc-secret"}, 400)
	e.do("PUT", o+"/sso", tok, map[string]any{"issuer": kc.issuer(), "client_id": "x", "client_secret_ref": "local:oidc-secret", "group_roles": map[string]string{"g": "owner"}}, 400)
	sso := e.do("PUT", o+"/sso", tok, cfg, 200)
	if !strings.HasSuffix(sso["callback_url"].(string), "/api/v1/auth/oidc/callback") {
		t.Fatalf("sso: %v", sso)
	}

	// Alice is in /devs (a Keycloak group path) and is created on first sign-in.
	kc.user = map[string]any{"sub": "kc-alice", "email": "alice@example.test", "email_verified": true, "name": "Alice", "groups": []string{"/devs", "/other"}}
	loc := e.sso("/environments")
	if !strings.HasPrefix(loc, "/environments?sso_code=") {
		t.Fatalf("console redirect: %s", loc)
	}
	code := strings.TrimPrefix(loc, "/environments?sso_code=")
	ex := e.exchange(noFollow, code, 200)
	atok := ex["token"].(string)
	if m(ex["user"])["email"] != "alice@example.test" || len(list(ex["orgs"])) != 1 || role("alice@example.test") != "developer" {
		t.Fatalf("exchange: %v", ex)
	}
	e.do("GET", o+"/environments", atok, nil, 200)
	e.exchange(noFollow, code, 401) // one-time

	// Alice moves to platform-admins: the next sign-in updates her role.
	kc.user["groups"] = []string{"platform-admins"}
	if loc := e.sso("/"); !strings.Contains(loc, "sso_code=") || role("alice@example.test") != "admin" {
		t.Fatalf("role sync: %s %s", loc, role("alice@example.test"))
	}

	refused := func(why string) {
		t.Helper()
		loc := e.sso("/")
		if !strings.HasPrefix(loc, "/login?sso_error=") {
			t.Fatalf("%s: expected refusal, got %s", why, loc)
		}
		msg, _ := url.QueryUnescape(strings.TrimPrefix(loc, "/login?sso_error="))
		if !strings.Contains(msg, why) {
			t.Fatalf("refusal %q does not mention %q", msg, why)
		}
	}
	kc.user = map[string]any{"sub": "kc-bob", "email": "bob@example.test", "email_verified": true, "groups": []string{"sales"}}
	refused("none of your groups")
	kc.user = map[string]any{"sub": "kc-eve", "email": "eve@evil.test", "email_verified": true, "groups": []string{"devs"}}
	refused("domain is not allowed")
	kc.user = map[string]any{"sub": "kc-dan", "email": "dan@example.test", "email_verified": false, "groups": []string{"devs"}}
	refused("not verified")
	kc.user = map[string]any{"sub": "kc-alice", "email": "alice@example.test", "email_verified": true, "groups": []string{"devs"}}
	kc.signWith = rogue
	refused("signature is invalid")
	kc.signWith = nil
	// A replayed state is refused.
	start := location(t, e.ts.URL+"/api/v1/auth/oidc/acme/start")
	cb := location(t, start)
	location(t, cb)
	if l := location(t, cb); !strings.Contains(l, "sso_error=") {
		t.Fatalf("replayed callback: %s", l)
	}
	// An open redirect is not possible.
	if loc := e.sso("//evil.test/x"); !strings.HasPrefix(loc, "/?sso_code=") {
		t.Fatalf("redirect not sanitized: %s", loc)
	}
	// The owner is never demoted by the identity provider.
	kc.user = map[string]any{"sub": "kc-admin", "email": adminEmail, "email_verified": true, "groups": []string{"devs"}}
	e.sso("/")
	if role(adminEmail) != "owner" {
		t.Fatalf("owner demoted to %s", role(adminEmail))
	}
	if lastAuditSeqAction(e, tok, "auth.sso_login") == 0 {
		t.Fatal("sso not audited")
	}

	// ---- SCIM ----
	e.do("POST", o+"/scim-tokens", atok, map[string]any{"name": "okta"}, 403) // alice is a developer again
	st := e.do("POST", o+"/scim-tokens", tok, map[string]any{"name": "keycloak"}, 201)
	stok := st["token"].(string)
	if !strings.HasPrefix(stok, "aesc_") || !strings.HasSuffix(st["scim_base_url"].(string), "/scim/v2/acme") {
		t.Fatalf("scim token: %v", st)
	}
	scimReq(e, "GET", "/ServiceProviderConfig", "aesc_wrong", nil, 401)
	scimReq(e, "GET", "/ServiceProviderConfig", tok, nil, 401) // a session token is not a SCIM token
	if spc := scimReq(e, "GET", "/ServiceProviderConfig", stok, nil, 200); m(spc["patch"])["supported"] != true {
		t.Fatalf("spc: %v", spc)
	}
	if rt := scimReq(e, "GET", "/ResourceTypes", stok, nil, 200); rt["totalResults"].(float64) != 2 {
		t.Fatalf("resource types: %v", rt)
	}
	carol := scimReq(e, "POST", "/Users", stok, map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": "carol@example.test", "externalId": "00u1",
		"name": map[string]any{"givenName": "Carol", "familyName": "Ng"}, "emails": []map[string]any{{"value": "carol@example.test", "primary": true, "type": "work"}}, "active": true}, 201)
	cid := carol["id"].(string)
	if carol["active"] != true || !strings.HasSuffix(m(carol["meta"])["location"].(string), "/Users/"+cid) || role("carol@example.test") != "" {
		t.Fatalf("carol: %v role=%s", carol, role("carol@example.test"))
	}
	if r := scimReq(e, "POST", "/Users", stok, map[string]any{"userName": "Carol@example.test"}, 409); r["scimType"] != "uniqueness" {
		t.Fatalf("duplicate: %v", r)
	}
	if l := scimReq(e, "GET", "/Users?filter="+url.QueryEscape(`userName eq "carol@example.test"`), stok, nil, 200); l["totalResults"].(float64) != 1 {
		t.Fatalf("filter: %v", l)
	}
	if l := scimReq(e, "GET", "/Users?filter="+url.QueryEscape(`userName eq "nobody@example.test"`), stok, nil, 200); l["totalResults"].(float64) != 0 || len(list(l["Resources"])) != 0 {
		t.Fatalf("empty filter: %v", l)
	}
	if r := scimReq(e, "GET", "/Users?filter="+url.QueryEscape(`title co "x"`), stok, nil, 400); r["scimType"] != "invalidFilter" {
		t.Fatalf("bad filter: %v", r)
	}
	devs := scimReq(e, "POST", "/Groups", stok, map[string]any{"displayName": "devs", "members": []map[string]any{{"value": cid}}}, 201)
	if role("carol@example.test") != "developer" || len(list(devs["members"])) != 1 {
		t.Fatalf("group role: %s %v", role("carol@example.test"), devs)
	}
	scimReq(e, "POST", "/Groups", stok, map[string]any{"displayName": "devs"}, 409)
	admins := scimReq(e, "POST", "/Groups", stok, map[string]any{"displayName": "platform-admins"}, 201)
	scimReq(e, "PATCH", "/Groups/"+admins["id"].(string), stok, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "add", "path": "members", "value": []map[string]any{{"value": cid}}}}}, 200)
	if role("carol@example.test") != "admin" {
		t.Fatalf("after adding to admins: %s", role("carol@example.test"))
	}
	scimReq(e, "PATCH", "/Groups/"+admins["id"].(string), stok, map[string]any{"Operations": []map[string]any{{"op": "remove", "path": `members[value eq "` + cid + `"]`}}}, 200)
	if role("carol@example.test") != "developer" {
		t.Fatalf("after removal: %s", role("carol@example.test"))
	}
	if u := scimReq(e, "GET", "/Users/"+cid, stok, nil, 200); len(list(u["groups"])) != 1 {
		t.Fatalf("user groups: %v", u)
	}
	// Carol signs in with SSO, then Entra-style deactivation ("False" as a string) revokes it.
	kc.user = map[string]any{"sub": "kc-carol", "email": "carol@example.test", "email_verified": true, "groups": []string{"devs"}}
	ctok := e.exchange(noFollow, strings.SplitN(e.sso("/"), "sso_code=", 2)[1], 200)["token"].(string)
	e.do("GET", o+"/environments", ctok, nil, 200)
	u := scimReq(e, "PATCH", "/Users/"+cid, stok, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "Replace", "path": "active", "value": "False"}}}, 200)
	if u["active"] != false || role("carol@example.test") != "" {
		t.Fatalf("deactivated: %v role=%s", u, role("carol@example.test"))
	}
	e.do("GET", "/api/v1/me", ctok, nil, 401)
	// Reactivation (Okta-style value object) restores the group role.
	scimReq(e, "PATCH", "/Users/"+cid, stok, map[string]any{"Operations": []map[string]any{{"op": "replace", "value": map[string]any{"active": true, "name.givenName": "Caroline"}}}}, 200)
	if role("carol@example.test") != "developer" {
		t.Fatalf("reactivated: %s", role("carol@example.test"))
	}
	put := scimReq(e, "PUT", "/Users/"+cid, stok, map[string]any{"userName": "carol@example.test", "name": map[string]any{"givenName": "Carol", "familyName": "Ng-Lee"}, "active": true}, 200)
	if m(put["name"])["familyName"] != "Ng-Lee" {
		t.Fatalf("put: %v", put)
	}
	scimReq(e, "DELETE", "/Groups/"+devs["id"].(string), stok, nil, 204)
	if role("carol@example.test") != "" {
		t.Fatalf("group deletion should remove the role: %s", role("carol@example.test"))
	}
	scimReq(e, "DELETE", "/Users/"+cid, stok, nil, 204)
	scimReq(e, "GET", "/Users/"+cid, stok, nil, 404)
	// Revoked SCIM tokens stop working.
	tid := m(st["scim_token"])["id"].(string)
	e.do("DELETE", o+"/scim-tokens/"+tid, tok, nil, 200)
	scimReq(e, "GET", "/Users", stok, nil, 401)
	for _, a := range []string{"identity.sso_configured", "identity.scim_user_created", "identity.scim_role_synced", "identity.scim_user_deactivated", "identity.scim_user_deleted"} {
		if lastAuditSeqAction(e, tok, a) == 0 {
			t.Fatalf("%s not audited", a)
		}
	}
}

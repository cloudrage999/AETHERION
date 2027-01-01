package api_test

import (
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"
)

func m(v any) map[string]any { x, _ := v.(map[string]any); return x }

// sys runs one statement with row-level security off, scanning into dst when given.
func (e *env) sys(q string, dst any, args ...any) {
	e.t.Helper()
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		if dst == nil {
			_, err := tx.Exec(e.ctx, q, args...)
			return err
		}
		return tx.QueryRow(e.ctx, q, args...).Scan(dst)
	}); err != nil {
		e.t.Fatal(err)
	}
}

// An organization chooses its identity provider, so the provider may say anything about anyone.
// What it says must not count outside that organization.
func TestFederatedSessionStaysInItsOrganization(t *testing.T) {
	e := setupCell(t, "cell-fedscope", "acme")
	tok := e.login(adminEmail, adminPass)
	e.do("POST", "/api/v1/orgs/acme/members", tok, map[string]any{"email": "mallory@evil.test", "display_name": "M", "role": "viewer", "password": "mallory-long-password"}, 201)
	mt := e.login("mallory@evil.test", "mallory-long-password")
	e.do("POST", "/api/v1/orgs", mt, map[string]any{"slug": "evil", "name": "Evil"}, 201)
	e.do("POST", "/api/v1/orgs/evil/secrets", mt, map[string]any{"name": "s", "value": "oidc-client-secret"}, 201)

	// confined checks a session in which mallory's provider claimed to be the platform administrator.
	confined := func(how, st string) {
		t.Helper()
		me := e.do("GET", "/api/v1/me", st, nil, 200)
		if m(me["user"])["platform_admin"] != false || me["sso_session"] != true {
			t.Fatalf("%s: me %v", how, me)
		}
		orgs := list(me, "orgs")
		if len(orgs) != 1 || m(orgs[0])["slug"] != "evil" {
			t.Fatalf("%s: orgs %v", how, orgs)
		}
		e.do("GET", "/api/v1/orgs/evil", st, nil, 200)
		e.do("GET", "/api/v1/orgs/acme", st, nil, 404)
		e.do("GET", "/api/v1/orgs/acme/members", st, nil, 404)
		e.do("POST", "/api/v1/orgs/acme/tokens", st, map[string]any{"name": "x", "scopes": []string{"read"}, "ttl_days": 1}, 404)
		e.do("GET", "/api/v1/platform/workers", st, nil, 403)
		e.do("GET", "/api/v1/platform/secret-grants", st, nil, 403)
		e.do("POST", "/api/v1/orgs", st, map[string]any{"slug": "third", "name": "Third"}, 403)
		e.do("POST", "/api/v1/auth/second-factor", st, map[string]any{}, 403) // asks for the real password
		// The real administrator's sessions are neither shown nor ended.
		for _, x := range list(e.do("GET", "/api/v1/me/sessions", st, nil, 200), "items") {
			s := m(x)
			if s["current"] != true && s["revoked_at"] == nil {
				var sso *string
				e.sys(`SELECT sso_tenant_id::text FROM sessions WHERE id=$1`, &sso, s["id"])
				if sso == nil {
					t.Fatalf("%s: sees another sign-in %v", how, s)
				}
			}
		}
		e.do("POST", "/api/v1/me/sessions/revoke-others", st, nil, 200)
		e.do("GET", "/api/v1/orgs/acme", tok, nil, 200)
	}

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kc := &fakeKeycloak{key: key, codes: map[string]map[string]string{}}
	kc.srv = httptest.NewServer(kc)
	defer kc.srv.Close()
	e.do("PUT", "/api/v1/orgs/evil/sso", mt, map[string]any{"issuer": kc.issuer(), "client_id": "aetherion", "client_secret_ref": "local:s", "default_role": "admin"}, 200)
	kc.user = map[string]any{"sub": "x", "email": adminEmail, "email_verified": true}
	oidc := func() string {
		loc := location(t, location(t, location(t, e.ts.URL+"/api/v1/auth/oidc/evil/start?redirect="+url.QueryEscape("/"))))
		return strings.SplitN(loc, "sso_code=", 2)[1]
	}
	ex := e.exchange(noFollow, oidc(), 200)
	if len(list(ex, "orgs")) != 1 || m(ex["user"])["platform_admin"] != false {
		t.Fatalf("exchange: %v", ex)
	}
	confined("oidc", ex["token"].(string))

	// Only the browser that started a sign-in can finish it.
	e.exchange(&http.Client{}, oidc(), 401)
	e.exchange(&http.Client{Jar: newJar()}, oidc(), 401)

	idp := newTestIdP(t, func() []byte {
		resp, err := http.Get(e.ts.URL + "/api/v1/auth/saml/evil/metadata")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return b
	})
	e.do("PUT", "/api/v1/orgs/evil/sso/saml", mt, map[string]any{"idp_metadata": idp.metadata(t), "default_role": "admin"}, 200)
	idp.session = &saml.Session{NameID: adminEmail, UserEmail: adminEmail}
	f := idp.samlLoginTo(e, "evil", "/")
	loc := e.samlPost("evil", f)
	if !strings.Contains(loc, "sso_code=") {
		t.Fatalf("saml: %s", loc)
	}
	confined("saml", e.exchange(noFollow, strings.SplitN(loc, "sso_code=", 2)[1], 200)["token"].(string))

	// Provisioning cannot change an account that is not the organization's alone.
	scim := e.do("POST", "/api/v1/orgs/evil/scim-tokens", mt, map[string]any{"name": "x"}, 201)["token"].(string)
	var adminName string
	e.sys(`SELECT display_name FROM users WHERE email=$1`, &adminName, adminEmail)
	e.do("DELETE", "/api/v1/orgs/evil/members/"+userID(e, adminEmail), mt, nil, 0)
	u := scimReq(e, "POST", "/scim/v2/evil/Users", scim, map[string]any{"userName": adminEmail, "displayName": "Renamed", "active": true}, 201)
	id := u["id"].(string)
	scimReq(e, "PUT", "/scim/v2/evil/Users/"+id, scim, map[string]any{"userName": adminEmail, "displayName": "Renamed", "active": true}, 200)
	scimReq(e, "DELETE", "/scim/v2/evil/Users/"+id, scim, nil, 204)
	var now string
	e.sys(`SELECT display_name FROM users WHERE email=$1`, &now, adminEmail)
	if now != adminName {
		t.Fatalf("renamed to %q", now)
	}
	e.do("GET", "/api/v1/orgs/acme", tok, nil, 200) // still signed in
	e.sys(`UPDATE users SET disabled=true WHERE email='mallory@evil.test'`, nil)
	scimReq(e, "POST", "/scim/v2/evil/Users", scim, map[string]any{"userName": "mallory@evil.test", "active": true}, 409)
	var off bool
	e.sys(`SELECT disabled FROM users WHERE email='mallory@evil.test'`, &off)
	if !off {
		t.Fatal("an organization enabled an account that was disabled for the installation")
	}
}

// Whoever chooses the identity provider can have it say they are an owner.
func TestOnlyOwnersChooseIdentityProvider(t *testing.T) {
	e := setupCell(t, "cell-fedowner", "acme")
	tok := e.login(adminEmail, adminPass)
	e.do("POST", "/api/v1/orgs/acme/members", tok, map[string]any{"email": "adm@example.test", "display_name": "A", "role": "admin", "password": "long-enough-password"}, 201)
	at := e.login("adm@example.test", "long-enough-password")
	o := "/api/v1/orgs/acme"
	e.do("PUT", o+"/sso", at, map[string]any{"issuer": "https://idp.example.com", "client_id": "x", "client_secret_ref": "local:s"}, 403)
	e.do("PUT", o+"/sso/saml", at, map[string]any{"idp_metadata": "x"}, 403)
	e.do("PUT", o+"/ldap", at, map[string]any{"url": "ldaps://ldap.example.com"}, 403)
}

func userID(e *env, email string) string {
	var id string
	e.sys(`SELECT id::text FROM users WHERE email=$1`, &id, email)
	return id
}

package api_test

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/identity"
)

func TestSecondFactor(t *testing.T) {
	e := setup(t)
	const sf = "/api/v1/auth/second-factor"
	sysExec := func(q string, args ...any) {
		t.Helper()
		if err := e.srv.DB.System(context.Background(), func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), q, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	signIn := func(email, pass, code string, want int) map[string]any {
		t.Helper()
		return e.do("POST", "/api/v1/auth/login", "", map[string]any{"email": email, "password": pass, "code": code}, want)
	}
	errCode := func(r map[string]any) any { return r["error"].(map[string]any)["code"] }
	enrol := func(tok, pass string) (secret []byte, recovery []any) {
		t.Helper()
		s := e.do("POST", sf, tok, map[string]any{"current_password": pass}, 200)["secret"].(string)
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		now := identity.TOTP(secret, identity.TOTPStep(time.Now()))
		return secret, e.do("POST", sf+"/confirm", tok, map[string]any{"code": now}, 200)["recovery_codes"].([]any)
	}
	tok := e.login(adminEmail, adminPass)
	dev := addMember(e, tok, "dev@example.test", "developer")
	other := e.login(adminEmail, adminPass)
	settings := func(extra map[string]any) map[string]any {
		in := map[string]any{"allowed_providers": []string{}, "max_token_ttl_days": 90}
		for k, v := range extra {
			in[k] = v
		}
		return in
	}

	// Requiring it before having it would lock the caller out.
	e.do("PUT", acme+"/settings", tok, settings(map[string]any{"require_second_factor": true}), 400)

	// Setting it up asks for the password, and a wrong first code does not turn it on.
	e.do("POST", sf, tok, map[string]any{"current_password": "wrong"}, 403)
	e.do("POST", sf, tok, map[string]any{"current_password": adminPass}, 200)
	e.do("POST", sf+"/confirm", tok, map[string]any{"code": "000000x"}, 403)
	signIn(adminEmail, adminPass, "", 200)
	secret, recovery := enrol(tok, adminPass)
	if len(recovery) != 10 {
		t.Fatalf("recovery codes: %v", recovery)
	}
	e.do("GET", "/api/v1/me", other, nil, 401) // other sessions ended
	e.do("POST", sf, tok, map[string]any{"current_password": adminPass}, 400)

	// The password alone no longer signs in, and a code works once.
	if got := errCode(signIn(adminEmail, adminPass, "", 401)); got != "second_factor_needed" {
		t.Fatalf("without a code: %v", got)
	}
	if got := errCode(signIn(adminEmail, "not the password", "", 401)); got != "invalid_credentials" {
		t.Fatalf("a wrong password must not reveal the second factor: %v", got)
	}
	next := identity.TOTP(secret, identity.TOTPStep(time.Now())+1)
	signIn(adminEmail, adminPass, next, 200)
	if got := errCode(signIn(adminEmail, adminPass, next, 401)); got != "wrong_code" {
		t.Fatalf("a code must not work twice: %v", got)
	}
	signIn(adminEmail, adminPass, strings.ToLower(recovery[0].(string)), 200)
	signIn(adminEmail, adminPass, recovery[0].(string), 401)
	if left := e.do("GET", sf, tok, nil, 200)["recovery_codes_left"]; left != float64(9) {
		t.Fatalf("recovery codes left: %v", left)
	}

	// Guessing codes is delayed like guessing passwords.
	for i := 0; i < 5; i++ {
		signIn(adminEmail, adminPass, "111111x", 401)
	}
	signIn(adminEmail, adminPass, recovery[1].(string), 429)
	sysExec(`DELETE FROM login_throttle`)

	// An organization can require it. Sessions without it are refused there, tokens keep working.
	api := e.do("POST", acme+"/tokens", dev, map[string]any{"name": "ci", "scopes": []string{"read"}, "ttl_days": 1}, 201)["token"].(string)
	e.do("PUT", acme+"/settings", tok, settings(map[string]any{"require_second_factor": true}), 200)
	if got := errCode(e.do("GET", acme+"/summary", dev, nil, 403)); got != "second_factor_required" {
		t.Fatalf("dev without a second factor: %v", got)
	}
	if got := jsonOf(e.do("GET", "/api/v1/me", dev, nil, 200)["second_factor_missing"]); got != `["acme"]` {
		t.Fatalf("me: %s", got)
	}
	e.do("GET", acme+"/summary", api, nil, 200)
	// A client that does not know the setting leaves it on.
	if st := e.do("PUT", acme+"/settings", tok, settings(nil), 200)["settings"].(map[string]any); st["require_second_factor"] != true {
		t.Fatalf("settings: %v", st)
	}
	// Only this organization's own identity provider vouches instead.
	sysExec(`UPDATE sessions SET sso_tenant_id=gen_random_uuid() WHERE user_id=(SELECT id FROM users WHERE email='dev@example.test')`)
	e.do("GET", acme+"/summary", dev, nil, 404) // and another one's sign-in does not reach it at all
	sysExec(`UPDATE sessions SET directory=true, sso_tenant_id=(SELECT id FROM organizations WHERE slug='acme') WHERE user_id=(SELECT id FROM users WHERE email='dev@example.test')`)
	e.do("GET", acme+"/summary", dev, nil, 403) // a directory checks a password only
	sysExec(`UPDATE sessions SET directory=false, sso_tenant_id=(SELECT id FROM organizations WHERE slug='acme') WHERE user_id=(SELECT id FROM users WHERE email='dev@example.test')`)
	e.do("GET", acme+"/summary", dev, nil, 200)
	sysExec(`UPDATE sessions SET sso_tenant_id=NULL`)
	_, devCodes := enrol(dev, "long-password-1")
	e.do("GET", acme+"/summary", dev, nil, 200)

	// Lost device: only a platform administrator resets it, for somebody else, with a reason.
	reset := "/api/v1/platform/second-factor/reset"
	e.do("POST", reset, dev, map[string]any{"email": adminEmail, "reason": "x"}, 403)
	e.do("POST", reset, tok, map[string]any{"email": "dev@example.test"}, 400)
	e.do("POST", reset, tok, map[string]any{"email": adminEmail, "reason": "x"}, 400)
	e.do("POST", reset, tok, map[string]any{"email": "dev@example.test", "reason": "lost phone, checked by video call"}, 204)
	e.do("GET", "/api/v1/me", dev, nil, 401)
	dev = e.login("dev@example.test", "long-password-1")
	e.do("GET", acme+"/summary", dev, nil, 403)
	_, devCodes2 := enrol(dev, "long-password-1")
	e.do("POST", sf+"/disable", dev, map[string]any{"code": devCodes[0]}, 403) // codes of the old one are gone

	// Turning it off needs a code, and the requirement holds again at once.
	e.do("POST", sf+"/disable", dev, map[string]any{"code": devCodes2[0]}, 204)
	e.do("GET", acme+"/summary", dev, nil, 403)

	// The operator's last resort.
	if err := e.srv.ResetSecondFactorAsOperator(context.Background(), adminEmail); err != nil {
		t.Fatal(err)
	}
	signIn(adminEmail, adminPass, "", 200)
	if log := jsonOf(e.do("GET", acme+"/audit?action=auth.", api, nil, 403)); strings.Contains(log, "secret") {
		t.Fatal(log)
	}
}

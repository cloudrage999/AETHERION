package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// secondFactorMissing reports whether a session lacks what an organization with the
// second-factor requirement asks for: a second factor checked here, or a sign-in through that same
// organization's identity provider. Another organization's provider does not count, and neither does
// a directory, which checks a password only.
func secondFactorMissing(p *identity.Principal, orgID string) bool {
	return !p.SecondFactor && (p.SSOTenantID != orgID || p.Directory)
}

// accountAction runs a change to the caller's own account that checks a password or a code. It is
// only for interactive sessions, counts wrong attempts like a sign-in, so that a stolen session
// cannot be used to guess, and is audited in the caller's organizations. It reports success and
// otherwise has answered.
func (s *Server) accountAction(w http.ResponseWriter, r *http.Request, action string, fn func(tx pgx.Tx) (map[string]any, error)) bool {
	p := principal(r)
	if p.Kind != "user" {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "this needs an interactive session, not a token"))
		return false
	}
	account, ip := identity.NormalizeEmail(p.Email), httpx.ClientIP(r)
	err := s.Identity.SignInAllowed(r.Context(), account, ip)
	if err == nil {
		err = s.DB.System(r.Context(), func(tx pgx.Tx) error {
			payload, err := fn(tx)
			if err != nil {
				return err
			}
			return s.auditAccount(r, tx, p.UserID, p.Actor(), action, payload)
		})
	}
	var te *identity.ThrottledError
	wrong := errors.Is(err, identity.ErrInvalidCredentials) || errors.Is(err, identity.ErrWrongCode)
	switch {
	case err == nil:
		return true
	case errors.As(err, &te):
		w.Header().Set("Retry-After", strconv.Itoa(int(te.Wait.Seconds())+1))
		err = httpx.Errorf(429, "sign_in_delayed", "%s", te.Error())
	case wrong:
		if ferr := s.Identity.SignInFailed(r.Context(), account, ip); ferr != nil {
			err = ferr
		} else if errors.Is(err, identity.ErrWrongCode) {
			err = httpx.Errorf(403, "wrong_code", "%s", err.Error()) // not 401: the session is fine
		} else {
			err = httpx.Errorf(403, "wrong_password", "the current password is not correct")
		}
	}
	httpx.Fail(w, r, mapErr(err))
	return false
}

// auditAccount records an account event in every organization the user belongs to.
func (s *Server) auditAccount(r *http.Request, tx pgx.Tx, userID, actor, action string, payload map[string]any) error {
	orgs, err := tenancy.OrgsForUser(r.Context(), tx, userID)
	if err != nil {
		return err
	}
	for _, o := range orgs {
		if _, err := audit.Append(r.Context(), tx, o.ID, o.CellID, audit.Entry{Actor: actor, ActorKind: "user", Action: action,
			Target: "user:" + userID, Outcome: "success", RequestID: logx.RequestID(r.Context()), Payload: payload}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) getSecondFactor(w http.ResponseWriter, r *http.Request) {
	var f identity.SecondFactor
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		f, err = s.Identity.SecondFactorState(r.Context(), tx, principal(r).UserID)
		return err
	}); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	httpx.JSON(w, 200, f)
}

func (s *Server) startSecondFactor(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[struct {
		Password string `json:"current_password"`
	}](w, r)
	if !ok {
		return
	}
	var secret, uri string
	if s.accountAction(w, r, "auth.second_factor_started", func(tx pgx.Tx) (map[string]any, error) {
		var err error
		secret, uri, err = s.Identity.StartSecondFactor(r.Context(), tx, principal(r), in.Password)
		return nil, err
	}) {
		w.Header().Set("Cache-Control", "no-store")
		httpx.JSON(w, 200, map[string]any{"secret": secret, "uri": uri})
	}
}

type codeInput struct {
	Code string `json:"code"`
}

// withCodes answers with new recovery codes.
func (s *Server) withCodes(w http.ResponseWriter, r *http.Request, action string, fn func(tx pgx.Tx, code string) ([]string, error)) {
	in, ok := decodeInto[codeInput](w, r)
	if !ok {
		return
	}
	var codes []string
	if s.accountAction(w, r, action, func(tx pgx.Tx) (map[string]any, error) {
		var err error
		codes, err = fn(tx, in.Code)
		return nil, err
	}) {
		w.Header().Set("Cache-Control", "no-store")
		httpx.JSON(w, 200, map[string]any{"recovery_codes": codes})
	}
}

func (s *Server) confirmSecondFactor(w http.ResponseWriter, r *http.Request) {
	s.withCodes(w, r, "auth.second_factor_on", func(tx pgx.Tx, code string) ([]string, error) {
		return s.Identity.ConfirmSecondFactor(r.Context(), tx, principal(r), code)
	})
}

func (s *Server) renewRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	s.withCodes(w, r, "auth.recovery_codes_renewed", func(tx pgx.Tx, code string) ([]string, error) {
		return s.Identity.RenewRecoveryCodes(r.Context(), tx, principal(r).UserID, code)
	})
}

func (s *Server) disableSecondFactor(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[codeInput](w, r)
	if !ok {
		return
	}
	if s.accountAction(w, r, "auth.second_factor_off", func(tx pgx.Tx) (map[string]any, error) {
		return nil, s.Identity.DisableSecondFactor(r.Context(), tx, principal(r).UserID, in.Code)
	}) {
		w.WriteHeader(204)
	}
}

// resetSecondFactor helps someone who lost both the device and the recovery codes.
func (s *Server) resetSecondFactor(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Kind != "user" || !p.PlatformAdmin {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "only platform administrators reset a second factor"))
		return
	}
	in, ok := decodeInto[struct {
		Email  string `json:"email"`
		Reason string `json:"reason"`
	}](w, r)
	if !ok {
		return
	}
	if in.Reason == "" || len(in.Reason) > 500 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "say why, and how you checked who is asking (up to 500 characters)"))
		return
	}
	if identity.NormalizeEmail(in.Email) == identity.NormalizeEmail(p.Email) {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "turn your own second factor off with a code instead"))
		return
	}
	if err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		u, err := s.Identity.ResetSecondFactor(r.Context(), tx, in.Email, p.Actor(), in.Reason)
		if err != nil {
			return err
		}
		return s.auditAccount(r, tx, u.ID, p.Actor(), "auth.second_factor_reset", map[string]any{"reason": in.Reason})
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

// ResetSecondFactorAsOperator is the last resort of who runs the installation: the only platform
// administrator lost their device and codes. It needs the control plane's own configuration.
func (s *Server) ResetSecondFactorAsOperator(ctx context.Context, email string) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		u, err := s.Identity.ResetSecondFactor(ctx, tx, email, "operator", "aetherd reset-second-factor")
		if err != nil {
			return err
		}
		orgs, err := tenancy.OrgsForUser(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		for _, o := range orgs {
			if _, err := audit.Append(ctx, tx, o.ID, o.CellID, audit.Entry{Actor: "operator", ActorKind: "system", Action: "auth.second_factor_reset",
				Target: "user:" + u.ID, Outcome: "success", Payload: map[string]any{"reason": "aetherd reset-second-factor"}}); err != nil {
				return err
			}
		}
		return nil
	})
}

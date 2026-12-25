package forward

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// TokenCookie carries the workspace token after the first visit.
const TokenCookie = "aeth_ws_token"

// ServeToken is the forwarder for IDEs that have no login of their own (Eclipse Theia,
// CAP-INT-088): an HTTP reverse proxy, WebSockets included, that admits a request only with
// the workspace token. The first visit passes it as ?tkn=…; the proxy sets it as an HttpOnly,
// SameSite=Strict cookie and redirects to the same page without it, so the token does not stay
// in the address bar or reach the IDE. Every other request needs the cookie.
func ServeToken(ctx context.Context, ln net.Listener, target, token string) error {
	if len(token) < 24 {
		return errors.New("forward token missing or shorter than 24 characters")
	}
	h, err := TokenHandler(target, token)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// TokenHandler is ServeToken's handler.
func TokenHandler(target, token string) (http.Handler, error) {
	u, err := url.Parse("http://" + target)
	if err != nil {
		return nil, err
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	ok := func(v string) bool { return subtle.ConstantTimeCompare([]byte(v), []byte(token)) == 1 }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if t := q.Get("tkn"); t != "" {
			if !ok(t) {
				http.Error(w, "invalid workspace token", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: TokenCookie, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			q.Del("tkn")
			r.URL.RawQuery = q.Encode()
			http.Redirect(w, r, r.URL.RequestURI(), http.StatusFound)
			return
		}
		c, err := r.Cookie(TokenCookie)
		if err != nil || !ok(c.Value) {
			http.Error(w, "open this workspace from AETHERION: the link carries its token", http.StatusUnauthorized)
			return
		}
		// The token stays at the proxy.
		r.Header.Del("Cookie")
		for _, x := range r.Cookies() {
			if x.Name != TokenCookie {
				r.AddCookie(x)
			}
		}
		rp.ServeHTTP(w, r)
	}), nil
}

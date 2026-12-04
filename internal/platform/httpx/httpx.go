// Package httpx provides JSON helpers, the API error model and HTTP middleware.
package httpx

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/platform/metrics"
)

// MaxBodyBytes bounds request bodies.
const MaxBodyBytes = 1 << 20

// Error is the API error model.
type Error struct {
	Status  int            `json:"-"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Errorf builds an API error.
func Errorf(status int, code, format string, a ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, a...)}
}

// Common errors.
var (
	ErrUnauthenticated = &Error{Status: 401, Code: "unauthenticated", Message: "authentication required"}
	ErrForbidden       = &Error{Status: 403, Code: "forbidden", Message: "not permitted"}
	ErrNotFound        = &Error{Status: 404, Code: "not_found", Message: "resource not found"}
)

// JSON writes v with status.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// Fail writes an error response; unknown errors become 500 without leaking internals.
func Fail(w http.ResponseWriter, r *http.Request, err error) {
	var ae *Error
	if !errors.As(err, &ae) {
		logx.From(r.Context()).Error("internal error", "err", err)
		ae = &Error{Status: 500, Code: "internal", Message: "internal error"}
	}
	JSON(w, ae.Status, map[string]any{"error": map[string]any{
		"code": ae.Code, "message": ae.Message, "details": ae.Details, "request_id": logx.RequestID(r.Context()),
	}})
}

// Decode strictly decodes a bounded JSON body into v.
func Decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return Errorf(400, "invalid_body", "invalid JSON body: %v", err)
	}
	return nil
}

// QueryInt parses an integer query parameter with bounds.
func QueryInt(r *http.Request, key string, def, min, max int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(key))
	if err != nil {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int)        { s.status = code; s.ResponseWriter.WriteHeader(code) }
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Middleware is an http middleware.
type Middleware func(http.Handler) http.Handler

// Chain applies middlewares outermost-first.
func Chain(h http.Handler, m ...Middleware) http.Handler {
	for i := len(m) - 1; i >= 0; i-- {
		h = m[i](h)
	}
	return h
}

// RequestContext assigns a request ID (honouring a sane inbound X-Request-ID),
// logs, records metrics and recovers panics.
func RequestContext(base *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rid := r.Header.Get("X-Request-ID")
			if len(rid) == 0 || len(rid) > 64 || strings.ContainsAny(rid, " \n\r\t") {
				rid = ids.New()
			}
			w.Header().Set("X-Request-ID", rid)
			l := base.With("request_id", rid)
			ctx := logx.WithLogger(logx.WithRequestID(r.Context(), rid), l)
			sw := &statusWriter{ResponseWriter: w, status: 200}
			start := time.Now()
			defer func() {
				if p := recover(); p != nil {
					l.Error("panic", "panic", p, "stack", string(debug.Stack()))
					Fail(sw, r.WithContext(ctx), errors.New("panic"))
				}
				route := r.Pattern
				if route == "" {
					route = "unmatched"
				}
				d := time.Since(start)
				metrics.HTTPRequests.WithLabelValues(route, r.Method, strconv.Itoa(sw.status/100)+"xx").Inc()
				metrics.HTTPDuration.WithLabelValues(route, r.Method).Observe(d.Seconds())
				if r.URL.Path != "/healthz" && r.URL.Path != "/metrics" {
					l.Info("http", "method", r.Method, "path", r.URL.Path, "status", sw.status, "duration_ms", d.Milliseconds())
				}
			}()
			next.ServeHTTP(sw, r.WithContext(ctx))
		})
	}
}

// SecurityHeaders sets conservative browser security headers.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// CORS allows only explicitly configured origins (none by default: same-origin UI).
func CORS(origins []string) Middleware {
	allowed := map[string]bool{}
	for _, o := range origins {
		allowed[strings.TrimSpace(o)] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if o := r.Header.Get("Origin"); o != "" && allowed[o] {
				w.Header().Set("Access-Control-Allow-Origin", o)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, X-Request-ID")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
				if r.Method == http.MethodOptions {
					w.WriteHeader(204)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RateLimiter is a fixed-window limiter keyed by client (token prefix or IP).
type RateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	counts map[string]*bucket
}

type bucket struct {
	start time.Time
	n     int
}

// NewRateLimiter allows limit requests per window per key.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{limit: limit, window: window, counts: map[string]*bucket{}}
}

// Allow records a request for key and reports whether it is within the limit.
func (rl *RateLimiter) Allow(key string, now time.Time) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b := rl.counts[key]
	if b == nil || now.Sub(b.start) >= rl.window {
		if len(rl.counts) > 100_000 { // bound memory
			rl.counts = map[string]*bucket{}
		}
		b = &bucket{start: now}
		rl.counts[key] = b
	}
	b.n++
	if b.n > rl.limit {
		return false, rl.window - now.Sub(b.start)
	}
	return true, 0
}

// Middleware enforces the limit, keyed by bearer token hash prefix or remote IP.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := ClientIP(r)
		if a := r.Header.Get("Authorization"); len(a) > 20 {
			key = "tok:" + a[len(a)-12:]
		}
		ok, retry := rl.Allow(key, time.Now())
		if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
			Fail(w, r, Errorf(429, "rate_limited", "too many requests"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ClientIP returns the remote IP (proxy headers are not trusted by default).
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

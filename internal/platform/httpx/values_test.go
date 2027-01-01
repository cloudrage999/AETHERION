package httpx

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestNULCharacters(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":"x\u0000y\u0000"}`: "x\ufffdy\ufffd",
		`{"a":"x\\u0000"}`:       `x\u0000`, // the letters, not the character
		`{"a":"\\\u0000"}`:       "\\\ufffd",
		`{"a":"plain"}`:          "plain",
	} {
		var got struct{ A string }
		if err := json.Unmarshal(DropNUL([]byte(in)), &got); err != nil || got.A != want {
			t.Errorf("DropNUL(%s) = %q %v, want %q", in, got.A, err, want)
		}
		refused := Decode(httptest.NewRequest("POST", "/", strings.NewReader(in)), &got) != nil
		if refused != strings.Contains(want, "\ufffd") {
			t.Errorf("Decode(%s): refused %v", in, refused)
		}
	}
}

func TestFailTellsAWrongValueFromAnError(t *testing.T) {
	for code, want := range map[string]int{"22P02": 400, "22021": 400, "22012": 500, "23505": 500, "57014": 500} {
		w := httptest.NewRecorder()
		Fail(w, httptest.NewRequest("GET", "/", nil), fmt.Errorf("read: %w", &pgconn.PgError{Code: code, Message: "secret detail"}))
		if w.Code != want || strings.Contains(w.Body.String(), "secret detail") {
			t.Errorf("%s: %d %s, want %d", code, w.Code, w.Body, want)
		}
	}
	w := httptest.NewRecorder()
	if Fail(w, httptest.NewRequest("GET", "/", nil), errors.New("x")); w.Code != 500 {
		t.Errorf("an unknown error gave %d", w.Code)
	}
}

func TestFailTellsAnOutageFromAnError(t *testing.T) {
	for err, want := range map[error]int{
		&pgconn.PgError{Code: "57P01"}:                                  503,
		&pgconn.PgError{Code: "08006"}:                                  503,
		&pgconn.ConnectError{}:                                          503,
		io.ErrUnexpectedEOF:                                             503,
		&net.OpError{Op: "dial", Err: errors.New("connection refused")}: 503,
		&pgconn.PgError{Code: "42P01"}:                                  500,
		ErrNotFound:                                                     404, // a decision, not a failure
	} {
		w := httptest.NewRecorder()
		Fail(w, httptest.NewRequest("GET", "/", nil), fmt.Errorf("read: %w", err))
		if w.Code != want || (want == 503) != (w.Header().Get("Retry-After") != "") {
			t.Errorf("%#v: %d %v, want %d", err, w.Code, w.Header(), want)
		}
	}
}

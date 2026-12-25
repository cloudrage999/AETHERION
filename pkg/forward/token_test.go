package forward

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestServeToken checks the token gate in front of an IDE without its own login: no token,
// a wrong token and a forged cookie are refused; the token link sets the cookie, redirects to a
// clean URL, and the IDE never sees the token; WebSocket upgrades pass through.
func TestServeToken(t *testing.T) {
	var seenCookie, seenQuery string
	ide := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCookie, seenQuery = r.Header.Get("Cookie"), r.URL.RawQuery
		if r.Header.Get("Upgrade") == "websocket" {
			hj, _ := w.(http.Hijacker)
			c, buf, _ := hj.Hijack()
			_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = buf.Flush()
			line, _ := buf.ReadString('\n')
			_, _ = c.Write([]byte("echo:" + line))
			c.Close()
			return
		}
		_, _ = io.WriteString(w, "theia")
	}))
	defer ide.Close()
	token := "tok-0123456789abcdef0123456789"
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ServeToken(ctx, ln, strings.TrimPrefix(ide.URL, "http://"), token) }()
	base := "http://" + ln.Addr().String()
	get := func(c *http.Client, u string) (int, string) {
		res, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	plain := &http.Client{Timeout: 5 * time.Second}
	if code, _ := get(plain, base+"/"); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := get(plain, base+"/?tkn=wrong"); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	req, _ := http.NewRequest("GET", base+"/", nil)
	req.AddCookie(&http.Cookie{Name: TokenCookie, Value: "forged-0123456789abcdef0123"})
	if res, _ := plain.Do(req); res.StatusCode != 401 {
		t.Fatalf("forged cookie: %d", res.StatusCode)
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	if code, body := get(c, base+"/?tkn="+token+"&folder=x"); code != 200 || body != "theia" {
		t.Fatalf("token link: %d %q", code, body)
	}
	if strings.Contains(seenCookie, token) || strings.Contains(seenQuery, token) || seenQuery != "folder=x" {
		t.Fatalf("the IDE saw the token: cookie %q query %q", seenCookie, seenQuery)
	}
	// WebSocket upgrade with the cookie.
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /services HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: "+TokenCookie+"="+token+"\r\n\r\n")
	br := bufio.NewReader(conn)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("upgrade: %q", status)
	}
	for {
		l, _ := br.ReadString('\n')
		if l == "\r\n" || l == "" {
			break
		}
	}
	_, _ = io.WriteString(conn, "ping\n")
	if l, _ := br.ReadString('\n'); l != "echo:ping\n" {
		t.Fatalf("websocket data: %q", l)
	}
}

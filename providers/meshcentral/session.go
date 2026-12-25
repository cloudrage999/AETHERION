package meshcentral

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

type config struct {
	base       *url.URL
	user       string
	caPEM      string
	serverName string
	groups     []string
}

func parseConfig(m map[string]any) (config, error) {
	c := config{user: provider.StringParam(m, "user"), caPEM: provider.StringParam(m, "ca_cert"),
		serverName: provider.StringParam(m, "tls_server_name"), groups: provider.StringListParam(m, "groups")}
	var errs []error
	u, err := url.Parse(strings.TrimRight(provider.StringParam(m, "url"), "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" {
		errs = append(errs, errors.New("url must be the server's https URL, for example https://mesh.example.com"))
	} else {
		c.base = u
	}
	if c.user == "" {
		errs = append(errs, errors.New("user is required (a MeshCentral account with rights on the device groups)"))
	}
	if c.caPEM != "" {
		if p := x509.NewCertPool(); !p.AppendCertsFromPEM([]byte(c.caPEM)) {
			errs = append(errs, errors.New("ca_cert must be PEM-encoded certificates"))
		}
	}
	if provider.BoolParam(m, "insecure_skip_tls_verify", false) {
		errs = append(errs, errors.New("insecure_skip_tls_verify is not supported: give MeshCentral's root certificate in ca_cert"))
	}
	return c, errors.Join(errs...)
}

// session is one authenticated control channel (wss://…/control.ashx). MeshCentral pushes
// events on it too; replies are matched by responseid, or by action for the list commands
// that answer without one.
type session struct {
	ws   *websocket.Conn
	seq  atomic.Int64
	info map[string]any
	user map[string]any
}

const ioTimeout = 20 * time.Second

func dial(ctx context.Context, c config, secret string) (*session, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: c.serverName}
	if c.caPEM != "" {
		p := x509.NewCertPool()
		p.AppendCertsFromPEM([]byte(c.caPEM))
		tc.RootCAs = p
	}
	d := websocket.Dialer{TLSClientConfig: tc, HandshakeTimeout: ioTimeout, Proxy: http.ProxyFromEnvironment, NetDialContext: netguard.DialContext}
	u := *c.base
	u.Scheme = "wss"
	u.Path = strings.TrimRight(u.Path, "/") + "/control.ashx"
	h := http.Header{}
	h.Set("x-meshauth", base64.StdEncoding.EncodeToString([]byte(c.user))+","+base64.StdEncoding.EncodeToString([]byte(secret)))
	ws, resp, err := d.DialContext(ctx, u.String(), h)
	if err != nil {
		if resp != nil && (resp.StatusCode == 401 || resp.StatusCode == 403) {
			return nil, provider.WithCode(provider.Permanent("MeshCentral refused the credentials", nil), provider.CodeAuth)
		}
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) {
			return nil, provider.Permanent("MeshCentral's certificate is not trusted: give its root certificate in ca_cert", err)
		}
		return nil, provider.WithCode(provider.Transient("cannot reach MeshCentral", err), provider.CodeUnavailable)
	}
	ws.SetReadLimit(64 << 20)
	s := &session{ws: ws}
	// A signed-in session opens with serverinfo and userinfo; a refused one is closed.
	for s.info == nil || s.user == nil {
		m, err := s.read()
		if err != nil {
			ws.Close()
			return nil, provider.WithCode(provider.Permanent("MeshCentral closed the session: the user name or password is wrong, or the account needs two-factor sign-in", nil), provider.CodeAuth)
		}
		switch m["action"] {
		case "serverinfo":
			s.info, _ = m["serverinfo"].(map[string]any)
		case "userinfo":
			s.user, _ = m["userinfo"].(map[string]any)
		}
	}
	return s, nil
}

func (s *session) close() { s.ws.Close() }

func (s *session) read() (map[string]any, error) {
	_ = s.ws.SetReadDeadline(time.Now().Add(ioTimeout))
	_, b, err := s.ws.ReadMessage()
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("MeshCentral sent invalid JSON: %w", err)
	}
	return m, nil
}

// call sends a command and returns the reply. byAction is for commands whose reply carries
// no responseid (meshes).
func (s *session) call(cmd map[string]any, byAction bool) (map[string]any, error) {
	id := "aeth-" + strconv.FormatInt(s.seq.Add(1), 10)
	cmd["responseid"] = id
	_ = s.ws.SetWriteDeadline(time.Now().Add(ioTimeout))
	if err := s.ws.WriteJSON(cmd); err != nil {
		return nil, provider.WithCode(provider.Transient("MeshCentral connection lost", err), provider.CodeUnavailable)
	}
	for {
		m, err := s.read()
		if err != nil {
			return nil, provider.WithCode(provider.Transient("no answer from MeshCentral to "+fmt.Sprint(cmd["action"]), err), provider.CodeUnavailable)
		}
		if m["responseid"] == id || (byAction && m["action"] == cmd["action"] && m["responseid"] == nil) {
			return m, nil
		}
	}
}

// result turns a reply's result field into an error unless it is "ok".
func result(m map[string]any) error {
	r, _ := m["result"].(string)
	if r == "ok" {
		return nil
	}
	if r == "" {
		r = "no result"
	}
	if strings.Contains(r, "Access denied") || strings.Contains(r, "rights") {
		return provider.WithCode(provider.Business("MeshCentral: %s", r), provider.CodeAuth)
	}
	return provider.Business("MeshCentral: %s", r)
}

type group struct {
	ID, Name, Desc string
	Type           int
	Admin          bool
}

type node struct {
	ID, Name, Host, Group string
	Type, AgentID         int
	Conn, Power           int
	OS                    string
}

func (s *session) groups() ([]group, error) {
	m, err := s.call(map[string]any{"action": "meshes"}, true)
	if err != nil {
		return nil, err
	}
	uid, _ := s.user["_id"].(string)
	var out []group
	list, _ := m["meshes"].([]any)
	for _, x := range list {
		g, _ := x.(map[string]any)
		if g == nil || g["deleted"] != nil {
			continue
		}
		gr := group{ID: str(g["_id"]), Name: str(g["name"]), Desc: str(g["desc"]), Type: num(g["mtype"])}
		if l, ok := g["links"].(map[string]any); ok {
			if me, ok := l[uid].(map[string]any); ok {
				gr.Admin = uint32(num(me["rights"])) == 0xFFFFFFFF
			}
		}
		out = append(out, gr)
	}
	return out, nil
}

func (s *session) nodes() ([]node, error) {
	m, err := s.call(map[string]any{"action": "nodes"}, false)
	if err != nil {
		return nil, err
	}
	var out []node
	byGroup, _ := m["nodes"].(map[string]any)
	for gid, x := range byGroup {
		list, _ := x.([]any)
		for _, y := range list {
			n, _ := y.(map[string]any)
			if n == nil {
				continue
			}
			nd := node{ID: str(n["_id"]), Name: str(n["name"]), Host: str(n["host"]), Group: gid, Type: num(n["mtype"]),
				Conn: num(n["conn"]), Power: num(n["pwr"]), OS: str(n["osdesc"])}
			if a, ok := n["agent"].(map[string]any); ok {
				nd.AgentID = num(a["id"])
			}
			out = append(out, nd)
		}
	}
	return out, nil
}

func str(v any) string { s, _ := v.(string); return s }

func num(v any) int {
	f, _ := v.(float64)
	return int(f)
}

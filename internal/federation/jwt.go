package federation

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Minimal, strict OpenID Connect ID token verification: RS256 and ES256 only, keys from the
// provider's JWKS, issuer/audience/expiry/nonce checked. "none" and HMAC algorithms are
// refused so a token can never be verified with a public value.

// Discovery is the part of /.well-known/openid-configuration AETHERION uses.
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint,omitempty"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type cached struct {
	disc    *Discovery
	keys    map[string]crypto.PublicKey
	fetched time.Time
}

// idpHTTP reaches identity providers. Any organization owner can name one, so cloud metadata
// and link-local addresses are refused; private addresses stay allowed because self-hosted
// identity providers usually live there.
var idpHTTP = (&netguard.Policy{}).Client(10 * time.Second)

// Provider fetches and caches discovery documents and keys per issuer.
type Provider struct {
	HTTP  *http.Client
	mu    sync.Mutex
	cache map[string]*cached
}

func (p *Provider) client() *http.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	return idpHTTP
}

func (p *Provider) getJSON(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	resp, err := p.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: status %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// Discover returns the issuer's configuration and keys, refreshing every 10 minutes or when
// force is set (an unknown key id triggers one refresh, for key rotation).
func (p *Provider) Discover(ctx context.Context, issuer string, force bool) (*Discovery, map[string]crypto.PublicKey, error) {
	p.mu.Lock()
	if p.cache == nil {
		p.cache = map[string]*cached{}
	}
	c := p.cache[issuer]
	p.mu.Unlock()
	if c != nil && !force && time.Since(c.fetched) < 10*time.Minute {
		return c.disc, c.keys, nil
	}
	d := &Discovery{}
	if err := p.getJSON(ctx, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", d); err != nil {
		return nil, nil, fmt.Errorf("oidc discovery: %v", err)
	}
	if d.Issuer != issuer {
		return nil, nil, fmt.Errorf("oidc discovery: issuer %q does not match configured %q", d.Issuer, issuer)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := p.getJSON(ctx, d.JWKSURI, &set); err != nil {
		return nil, nil, fmt.Errorf("oidc keys: %v", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if pk, err := k.public(); err == nil {
			keys[k.Kid] = pk
		}
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("oidc keys: no usable signing keys")
	}
	p.mu.Lock()
	p.cache[issuer] = &cached{disc: d, keys: keys, fetched: time.Now()}
	p.mu.Unlock()
	return d, keys, nil
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err1 := b64(k.N)
		e, err2 := b64(k.E)
		if err1 != nil || err2 != nil || len(n) < 256 {
			return nil, errors.New("bad RSA key")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, errors.New("unsupported curve")
		}
		x, err1 := b64(k.X)
		y, err2 := b64(k.Y)
		if err1 != nil || err2 != nil {
			return nil, errors.New("bad EC key")
		}
		pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pk.Curve.IsOnCurve(pk.X, pk.Y) {
			return nil, errors.New("EC point not on curve")
		}
		return pk, nil
	}
	return nil, errors.New("unsupported key type")
}

// Claims are the verified ID token claims AETHERION reads.
type Claims struct {
	Issuer        string         `json:"iss"`
	Subject       string         `json:"sub"`
	Audience      audience       `json:"aud"`
	AZP           string         `json:"azp"`
	Expiry        int64          `json:"exp"`
	IssuedAt      int64          `json:"iat"`
	Nonce         string         `json:"nonce"`
	Email         string         `json:"email"`
	EmailVerified *bool          `json:"email_verified"`
	Name          string         `json:"name"`
	PreferredUser string         `json:"preferred_username"`
	Raw           map[string]any `json:"-"`
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// VerifyIDToken checks signature, issuer, audience, expiry and nonce.
func VerifyIDToken(raw string, keys map[string]crypto.PublicKey, issuer, clientID, nonce string, now time.Time) (*Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("id_token is not a JWS")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return nil, errors.New("bad id_token header")
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, errors.New("bad id_token header")
	}
	key, ok := keys[h.Kid]
	if !ok {
		if len(keys) == 1 && h.Kid == "" {
			for _, k := range keys {
				key = k
			}
		} else {
			return nil, errUnknownKey
		}
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, errors.New("bad id_token signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch h.Alg {
	case "RS256":
		pk, ok := key.(*rsa.PublicKey)
		if !ok || rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest[:], sig) != nil {
			return nil, errors.New("id_token signature is invalid")
		}
	case "ES256":
		pk, ok := key.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 || !ecdsa.Verify(pk, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, errors.New("id_token signature is invalid")
		}
	default:
		return nil, fmt.Errorf("id_token algorithm %q is not accepted", h.Alg)
	}
	pb, err := b64(parts[1])
	if err != nil {
		return nil, errors.New("bad id_token payload")
	}
	c := &Claims{}
	if err := json.Unmarshal(pb, c); err != nil {
		return nil, errors.New("bad id_token payload")
	}
	_ = json.Unmarshal(pb, &c.Raw)
	switch {
	case c.Issuer != issuer:
		return nil, errors.New("id_token issuer does not match")
	case !contains(c.Audience, clientID):
		return nil, errors.New("id_token audience does not include this client")
	case len(c.Audience) > 1 && c.AZP != "" && c.AZP != clientID:
		return nil, errors.New("id_token authorized party is another client")
	case c.Expiry == 0 || now.After(time.Unix(c.Expiry, 0).Add(time.Minute)):
		return nil, errors.New("id_token has expired")
	case c.IssuedAt > now.Add(5*time.Minute).Unix():
		return nil, errors.New("id_token is issued in the future")
	case nonce != "" && c.Nonce != nonce:
		return nil, errors.New("id_token nonce does not match")
	case c.Subject == "":
		return nil, errors.New("id_token has no subject")
	}
	return c, nil
}

var errUnknownKey = errors.New("id_token signed with an unknown key")

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Groups reads a groups claim that may be a list or a single string. Keycloak's group
// mapper can emit full paths ("/platform/admins"); both the path and its last segment match.
func (c *Claims) Groups(claim string) []string {
	var out []string
	add := func(g string) {
		out = append(out, g)
		if i := strings.LastIndex(g, "/"); i >= 0 && i < len(g)-1 {
			out = append(out, g[i+1:])
		}
	}
	switch v := c.Raw[claim].(type) {
	case []any:
		for _, g := range v {
			if s, ok := g.(string); ok {
				add(s)
			}
		}
	case string:
		add(v)
	}
	return out
}

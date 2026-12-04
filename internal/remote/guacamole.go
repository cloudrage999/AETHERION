package remote

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Apache Guacamole brokering (CAP-INT-042, CAP-INT-044/045/046) through the guacamole-auth-json
// extension. AETHERION builds the connection, including the credential, signs it with
// HMAC-SHA256 and encrypts it with AES-128-CBC under the key shared only with Guacamole. The
// browser receives a Guacamole session token, never the credential.

// GuacConnection is one connection in the JSON auth payload.
type GuacConnection struct {
	Protocol   string            `json:"protocol"`
	Parameters map[string]string `json:"parameters"`
}

// GuacPayload is the JSON the extension accepts.
type GuacPayload struct {
	Username    string                    `json:"username"`
	Expires     int64                     `json:"expires"` // milliseconds since the epoch
	Connections map[string]GuacConnection `json:"connections"`
}

// ParseGuacKey decodes the 128-bit key (32 hex digits) configured as json-secret-key.
func ParseGuacKey(s string) ([]byte, error) {
	k, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != 16 {
		return nil, fmt.Errorf("guacamole json-secret-key must be 32 hexadecimal digits")
	}
	return k, nil
}

// EncryptGuacPayload signs and encrypts a payload the way guacamole-auth-json expects:
// base64(AES-128-CBC(key, IV=0, HMAC-SHA256(key, json) || json)).
func EncryptGuacPayload(key []byte, p GuacPayload) (string, error) {
	js, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write(js)
	plain := append(m.Sum(nil), js...)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, bytes.Repeat([]byte{byte(pad)}, pad)...)
	b, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(b, make([]byte, aes.BlockSize)).CryptBlocks(out, plain)
	return base64.StdEncoding.EncodeToString(out), nil
}

// DecryptGuacPayload reverses EncryptGuacPayload and checks the signature. Guacamole does
// this on its side; AETHERION uses it in tests.
func DecryptGuacPayload(key []byte, data string) (*GuacPayload, error) {
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil || len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid payload")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(raw))
	cipher.NewCBCDecrypter(b, make([]byte, aes.BlockSize)).CryptBlocks(plain, raw)
	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(plain) {
		return nil, fmt.Errorf("invalid padding")
	}
	plain = plain[:len(plain)-pad]
	if len(plain) < sha256.Size {
		return nil, fmt.Errorf("payload too short")
	}
	m := hmac.New(sha256.New, key)
	m.Write(plain[sha256.Size:])
	if !hmac.Equal(m.Sum(nil), plain[:sha256.Size]) {
		return nil, fmt.Errorf("signature mismatch")
	}
	var p GuacPayload
	return &p, json.Unmarshal(plain[sha256.Size:], &p)
}

// GuacClientID is the identifier the Guacamole web client uses in /#/client/<id> for a
// connection of the JSON data source.
func GuacClientID(name string) string {
	return base64.StdEncoding.EncodeToString([]byte(name + "\x00c\x00json"))
}

var guacHTTP = &http.Client{Timeout: 15 * time.Second}

// GuacLogin exchanges an encrypted payload for a Guacamole auth token (POST /api/tokens).
func GuacLogin(ctx context.Context, base, data string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(base, "/")+"/api/tokens", strings.NewReader(url.Values{"data": {data}}.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := guacHTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("guacamole: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("guacamole rejected the session (status %d)", resp.StatusCode)
	}
	var out struct {
		AuthToken string `json:"authToken"`
	}
	if json.Unmarshal(body, &out) != nil || out.AuthToken == "" {
		return "", fmt.Errorf("guacamole returned no auth token")
	}
	return out.AuthToken, nil
}

// GuacLogout invalidates a session token (DELETE /api/tokens/<token>), which closes the
// connections opened with it.
func GuacLogout(ctx context.Context, base, token string) error {
	req, err := http.NewRequestWithContext(ctx, "DELETE", strings.TrimRight(base, "/")+"/api/tokens/"+url.PathEscape(token), nil)
	if err != nil {
		return err
	}
	resp, err := guacHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("guacamole: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != 404 {
		return fmt.Errorf("guacamole logout failed (status %d)", resp.StatusCode)
	}
	return nil
}

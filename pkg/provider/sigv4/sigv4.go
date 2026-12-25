// Package sigv4 signs HTTP requests with AWS Signature Version 4, for S3-compatible stores,
// MinIO's admin API and AWS service APIs. It has no dependencies beyond the standard library.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

func hmacSHA256(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

// SHA256Hex is the hex SHA-256 of b (the payload hash SigV4 signs).
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// uriEncode encodes per the SigV4 rules (RFC 3986 unreserved characters kept).
func uriEncode(s string, keepSlash bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && keepSlash:
			b.WriteByte(c)
		default:
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

// Credentials are an access key pair, with a session token for temporary credentials.
type Credentials struct {
	AccessKey, SecretKey, SessionToken string
}

// Sign adds Signature Version 4 headers to req for service ("s3", "ec2", ...) in region.
func Sign(req *http.Request, body []byte, c Credentials, region, service string, now time.Time) {
	SignPayload(req, SHA256Hex(body), c, region, service, now)
}

// UnsignedPayload lets streamed bodies be signed without hashing them first; the transport
// (TLS) and the transfer's own SHA-256 verification protect integrity.
const UnsignedPayload = "UNSIGNED-PAYLOAD"

// SignPayload signs req with the given payload hash (hex SHA-256 or UNSIGNED-PAYLOAD).
func SignPayload(req *http.Request, payload string, c Credentials, region, service string, now time.Time) {
	accessKey, secretKey := c.AccessKey, c.SecretKey
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}
	amzDate := now.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payload)
	host := req.URL.Host
	req.Host = host

	// Canonical query string.
	q := req.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var cq []string
	for _, k := range keys {
		vs := q[k]
		sort.Strings(vs)
		for _, v := range vs {
			cq = append(cq, uriEncode(k, false)+"="+uriEncode(v, false))
		}
	}
	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	headers := map[string]string{"host": host, "x-amz-content-sha256": payload, "x-amz-date": amzDate}
	if ct := req.Header.Get("Content-Type"); ct != "" {
		signed = append(signed, "content-type")
		headers["content-type"] = ct
	}
	// Every other x-amz-* header and Content-MD5 are signed too, so object lock settings
	// cannot be stripped or altered in transit.
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if _, done := headers[lk]; done || len(v) == 0 || !(strings.HasPrefix(lk, "x-amz-") || lk == "content-md5") {
			continue
		}
		signed = append(signed, lk)
		headers[lk] = strings.Join(v, ",")
	}
	sort.Strings(signed)
	var ch strings.Builder
	for _, h := range signed {
		ch.WriteString(h + ":" + strings.TrimSpace(headers[h]) + "\n")
	}
	path := req.URL.EscapedPath()
	if p, err := url.PathUnescape(path); err == nil {
		path = uriEncode(p, true)
	}
	if path == "" {
		path = "/"
	}
	canonical := strings.Join([]string{req.Method, path, strings.Join(cq, "&"), ch.String(), strings.Join(signed, ";"), payload}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + SHA256Hex([]byte(canonical))
	k := hmacSHA256([]byte("AWS4"+secretKey), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+strings.Join(signed, ";")+", Signature="+sig)
}

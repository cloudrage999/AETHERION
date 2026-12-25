package s3

import (
	"net/http"
	"time"

	"github.com/aetherion/aetherion/pkg/provider/sigv4"
)

func sha256Hex(b []byte) string { return sigv4.SHA256Hex(b) }

// sign adds AWS Signature Version 4 headers to req for the s3 service.
func sign(req *http.Request, body []byte, accessKey, secretKey, region string, now time.Time) {
	sigv4.Sign(req, body, sigv4.Credentials{AccessKey: accessKey, SecretKey: secretKey}, region, "s3", now)
}

const unsignedPayload = sigv4.UnsignedPayload

// signPayload signs req with the given payload hash (hex SHA-256 or UNSIGNED-PAYLOAD).
func signPayload(req *http.Request, payload, accessKey, secretKey, region string, now time.Time) {
	sigv4.SignPayload(req, payload, sigv4.Credentials{AccessKey: accessKey, SecretKey: secretKey}, region, "s3", now)
}

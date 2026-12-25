package sigv4

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The signing key derivation example from the AWS SigV4 documentation.
func TestSigningKey(t *testing.T) {
	k := hmacSHA256([]byte("AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"), "20120215")
	k = hmacSHA256(k, "us-east-1")
	k = hmacSHA256(k, "iam")
	k = hmacSHA256(k, "aws4_request")
	if got := SHA256Hex(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal(got)
	}
	const want = "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
	if got := sprintHex(k); got != want {
		t.Fatalf("signing key %s, want %s", got, want)
	}
	if uriEncode("a b/c~", true) != "a%20b/c~" {
		t.Fatal(uriEncode("a b/c~", true))
	}
}

func sprintHex(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, h[c>>4], h[c&15])
	}
	return string(out)
}

// A signed request names the service and region in its scope and carries the session token.
func TestSignScope(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://ec2.eu-west-1.amazonaws.com/?Action=DescribeInstances&Version=2016-11-15", nil)
	Sign(req, nil, Credentials{AccessKey: "AKIDEXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", SessionToken: "tok"}, "eu-west-1", "ec2", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	a := req.Header.Get("Authorization")
	if !strings.Contains(a, "Credential=AKIDEXAMPLE/20260102/eu-west-1/ec2/aws4_request") || req.Header.Get("X-Amz-Security-Token") != "tok" || !strings.Contains(a, "x-amz-security-token") {
		t.Fatal(a)
	}
}

// Package pqc holds AETHERION's post-quantum cryptography policy (CAP-SEC-031): hybrid
// ML-KEM key exchange for TLS, and ML-DSA-65 (FIPS 204) signatures used next to Ed25519, so
// that data recorded today cannot be decrypted, and signatures cannot be forged, by a future
// quantum computer, while clients without post-quantum support keep working.
//
// Key exchange uses Go's standard library (crypto/tls with crypto/mlkem). ML-DSA comes from
// Cloudflare's CIRCL until Go's crypto/mldsa leaves the internal tree.
package pqc

import (
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
)

// Mode is how a TLS endpoint treats post-quantum key exchange.
type Mode string

const (
	// Preferred offers hybrid post-quantum groups first and accepts classical clients.
	Preferred Mode = "preferred"
	// Required accepts only hybrid post-quantum groups (TLS 1.3); classical clients are refused.
	Required Mode = "required"
	// Off offers classical groups only. Meant for interoperability tests, not production.
	Off Mode = "off"
)

// Hybrid groups combine a classical ECDH share with ML-KEM; the session key is safe if either holds.
var Hybrid = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// Classical groups are kept for clients without post-quantum support.
var Classical = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

// ParseMode reads a mode; empty means Preferred.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case "":
		return Preferred, nil
	case Preferred, Required, Off:
		return m, nil
	}
	return "", fmt.Errorf("post-quantum TLS mode must be preferred, required or off, not %q", s)
}

// Groups returns the key exchange groups for a mode, most preferred first.
func Groups(m Mode) []tls.CurveID {
	switch m {
	case Required:
		return slices.Clone(Hybrid)
	case Off:
		return slices.Clone(Classical)
	}
	return append(slices.Clone(Hybrid), Classical...)
}

// Configure sets the key exchange groups (and TLS 1.3 when required) on a TLS configuration.
// It is used for both servers and clients.
func Configure(c *tls.Config, m Mode) {
	c.CurvePreferences = Groups(m)
	if m == Required {
		c.MinVersion = tls.VersionTLS13
	} else if c.MinVersion < tls.VersionTLS12 {
		c.MinVersion = tls.VersionTLS12
	}
}

// IsPostQuantum reports whether a negotiated group is a hybrid post-quantum group.
func IsPostQuantum(id tls.CurveID) bool { return slices.Contains(Hybrid, id) }

// GroupName is the IANA name of a group, for reports.
func GroupName(id tls.CurveID) string {
	if id == 0 {
		return "none"
	}
	return id.String()
}

// Describe reports a connection's key exchange.
func Describe(cs *tls.ConnectionState) map[string]any {
	if cs == nil {
		return map[string]any{"tls": false}
	}
	return map[string]any{"tls": true, "version": tls.VersionName(cs.Version), "group": GroupName(cs.CurveID),
		"post_quantum": IsPostQuantum(cs.CurveID), "cipher_suite": tls.CipherSuiteName(cs.CipherSuite)}
}

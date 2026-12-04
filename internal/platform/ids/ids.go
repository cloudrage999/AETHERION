// Package ids generates UUIDv7 identifiers (ADR-0006) and random tokens.
package ids

import (
	"crypto/rand"
	"encoding/base64"

	"github.com/google/uuid"
)

// New returns a new time-ordered UUIDv7 string.
func New() string { return uuid.Must(uuid.NewV7()).String() }

// Valid reports whether s is a syntactically valid UUID.
func Valid(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil
}

// Token returns prefix + 32 random bytes, base64url encoded (256 bits of entropy).
func Token(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

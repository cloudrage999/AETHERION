package identity

import (
	"testing"
	"time"
)

// Codes of RFC 6238, appendix B (SHA-1, last six digits).
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := TOTP(secret, TOTPStep(time.Unix(at, 0))); got != want {
			t.Errorf("%d: %s, want %s", at, got, want)
		}
	}
}

func TestCodeIsAcceptedOnceAndOnlyNearNow(t *testing.T) {
	secret, now := []byte("12345678901234567890"), time.Unix(1111111111, 0)
	cur := TOTPStep(now)
	for off, want := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		if _, ok := matchStep(secret, TOTP(secret, cur+off), now, 0); ok != want {
			t.Errorf("offset %d: %v", off, ok)
		}
	}
	if _, ok := matchStep(secret, TOTP(secret, cur), now, cur); ok {
		t.Error("a used code must not work again")
	}
}

package identity

import "testing"

func TestPasswordHashRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery staple") {
		t.Fatal("expected match")
	}
	if VerifyPassword(h, "wrong password entirely") {
		t.Fatal("expected mismatch")
	}
	if VerifyPassword("garbage", "x") {
		t.Fatal("garbage hash must not verify")
	}
}

func TestPasswordMinimumLength(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected error for short password")
	}
}

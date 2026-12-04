package backup

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestEncryptRoundTripAndTamper(t *testing.T) {
	key := TenantKey(bytes.Repeat([]byte{7}, 32), "tenant-a")
	if bytes.Equal(key, TenantKey(bytes.Repeat([]byte{7}, 32), "tenant-b")) {
		t.Fatal("keys must differ per tenant")
	}
	for _, size := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 17} {
		plain := make([]byte, size)
		_, _ = rand.Read(plain)
		var enc bytes.Buffer
		sum, n, err := Encrypt(key, "b1", &enc, bytes.NewReader(plain))
		want := sha256.Sum256(plain)
		if err != nil || n != int64(size) || !bytes.Equal(sum, want[:]) {
			t.Fatalf("encrypt %d: %v n=%d", size, err, n)
		}
		var dec bytes.Buffer
		got, err := Decrypt(key, "b1", &dec, bytes.NewReader(enc.Bytes()))
		if err != nil || !bytes.Equal(dec.Bytes(), plain) || !bytes.Equal(got, want[:]) {
			t.Fatalf("decrypt %d: %v", size, err)
		}
		// Wrong backup id, flipped byte and truncation all fail.
		if _, err := Decrypt(key, "b2", &bytes.Buffer{}, bytes.NewReader(enc.Bytes())); !errors.Is(err, ErrTampered) {
			t.Fatalf("splice to another backup must fail (%d)", size)
		}
		bad := bytes.Clone(enc.Bytes())
		bad[len(bad)-1] ^= 1
		if _, err := Decrypt(key, "b1", &bytes.Buffer{}, bytes.NewReader(bad)); !errors.Is(err, ErrTampered) {
			t.Fatalf("bit flip must fail (%d)", size)
		}
		if size > chunkSize {
			cut := enc.Bytes()[:12+4+chunkSize+16]
			if _, err := Decrypt(key, "b1", &bytes.Buffer{}, bytes.NewReader(cut)); !errors.Is(err, ErrTampered) {
				t.Fatalf("truncation must fail (%d)", size)
			}
		}
	}
}

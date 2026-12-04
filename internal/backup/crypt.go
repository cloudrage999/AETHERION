package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

// Artifacts are encrypted with AES-256-GCM in 1 MiB chunks (CAP-BDR-008). Each chunk's nonce
// is a random per-file prefix plus a counter, and its additional data binds the backup id
// and whether it is the final chunk, so reordering, truncation and splicing all fail.

const (
	chunkSize = 1 << 20
	magic     = "AEB1"
	finalBit  = uint32(1) << 31
)

// TenantKey derives the per-tenant artifact key from the platform master key.
func TenantKey(master []byte, tenantID string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("aetherion-backup-v1:" + tenantID))
	return m.Sum(nil)
}

func aead(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func nonce(prefix []byte, n uint32) []byte {
	out := make([]byte, 12)
	copy(out, prefix)
	binary.BigEndian.PutUint32(out[8:], n)
	return out
}

func aad(backupID string, final bool) []byte {
	if final {
		return []byte(backupID + "|final")
	}
	return []byte(backupID + "|chunk")
}

// Encrypt streams r to w encrypted; it returns the plaintext SHA-256 and size.
func Encrypt(key []byte, backupID string, w io.Writer, r io.Reader) ([]byte, int64, error) {
	g, err := aead(key)
	if err != nil {
		return nil, 0, err
	}
	prefix := make([]byte, 8)
	if _, err := rand.Read(prefix); err != nil {
		return nil, 0, err
	}
	if _, err := w.Write(append([]byte(magic), prefix...)); err != nil {
		return nil, 0, err
	}
	h := sha256.New()
	buf := make([]byte, chunkSize)
	next := make([]byte, chunkSize)
	var total int64
	n, err := io.ReadFull(r, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, 0, err
	}
	for i := uint32(0); ; i++ {
		if i == finalBit-1 {
			return nil, 0, errors.New("artifact too large")
		}
		m, rerr := io.ReadFull(r, next)
		if rerr != nil && rerr != io.ErrUnexpectedEOF && rerr != io.EOF {
			return nil, 0, rerr
		}
		final := m == 0
		h.Write(buf[:n])
		total += int64(n)
		sealed := g.Seal(nil, nonce(prefix, i), buf[:n], aad(backupID, final))
		hdr := uint32(len(sealed))
		if final {
			hdr |= finalBit
		}
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], hdr)
		if _, err := w.Write(lb[:]); err != nil {
			return nil, 0, err
		}
		if _, err := w.Write(sealed); err != nil {
			return nil, 0, err
		}
		if final {
			return h.Sum(nil), total, nil
		}
		buf, next, n = next, buf, m
	}
}

// ErrTampered is returned when an artifact fails authentication.
var ErrTampered = errors.New("backup artifact failed authentication")

// Decrypt streams an encrypted artifact to w, authenticating every chunk and requiring the
// final chunk. It returns the plaintext SHA-256.
func Decrypt(key []byte, backupID string, w io.Writer, r io.Reader) ([]byte, error) {
	g, err := aead(key)
	if err != nil {
		return nil, err
	}
	head := make([]byte, 12)
	if _, err := io.ReadFull(r, head); err != nil || string(head[:4]) != magic {
		return nil, ErrTampered
	}
	prefix := head[4:]
	h := sha256.New()
	for i := uint32(0); ; i++ {
		var lb [4]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return nil, ErrTampered // truncated before the final chunk
		}
		hdr := binary.BigEndian.Uint32(lb[:])
		final := hdr&finalBit != 0
		size := hdr &^ finalBit
		if size > chunkSize+uint32(g.Overhead()) {
			return nil, ErrTampered
		}
		sealed := make([]byte, size)
		if _, err := io.ReadFull(r, sealed); err != nil {
			return nil, ErrTampered
		}
		plain, err := g.Open(nil, nonce(prefix, i), sealed, aad(backupID, final))
		if err != nil {
			return nil, ErrTampered
		}
		h.Write(plain)
		if _, err := w.Write(plain); err != nil {
			return nil, err
		}
		if final {
			return h.Sum(nil), nil
		}
	}
}

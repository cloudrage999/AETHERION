package minio

// MinIO's admin API encrypts some request and response bodies (users, policy associations) with
// a key derived from the caller's secret key: salt (32 bytes) | AEAD id (1 byte) | nonce (8 bytes)
// | DARE/sio stream. The ids are 0 Argon2id+AES-256-GCM, 1 Argon2id+ChaCha20-Poly1305 and
// 2 PBKDF2-SHA256+AES-256-GCM (FIPS builds). This matches madmin-go's EncryptData/DecryptData.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"github.com/secure-io/sio-go"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

const (
	argon2idAESGCM     = 0x00
	argon2idChaCha20   = 0x01
	pbkdf2AESGCM       = 0x02
	argon2idTime       = 1
	argon2idMemory     = 64 * 1024
	argon2idThreads    = 4
	pbkdf2Cost         = 8192
	saltLen, nonceSize = 32, 8
)

func stream(id byte, password string, salt []byte) (*sio.Stream, error) {
	switch id {
	case argon2idAESGCM:
		return sio.AES_256_GCM.Stream(argon2.IDKey([]byte(password), salt, argon2idTime, argon2idMemory, argon2idThreads, 32))
	case argon2idChaCha20:
		return sio.ChaCha20Poly1305.Stream(argon2.IDKey([]byte(password), salt, argon2idTime, argon2idMemory, argon2idThreads, 32))
	case pbkdf2AESGCM:
		return sio.AES_256_GCM.Stream(pbkdf2.Key([]byte(password), salt, pbkdf2Cost, 32, sha256.New))
	}
	return nil, errors.New("unknown MinIO admin encryption scheme")
}

// encryptData encrypts data for the admin API with Argon2id and AES-256-GCM.
func encryptData(password string, data []byte) ([]byte, error) {
	salt := make([]byte, saltLen)
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	s, err := stream(argon2idAESGCM, password, salt)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(salt)
	out.WriteByte(argon2idAESGCM)
	out.Write(nonce)
	w := s.EncryptWriter(&out, nonce, nil)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// decryptData decrypts an admin API response body.
func decryptData(password string, data []byte) ([]byte, error) {
	if len(data) < saltLen+1+nonceSize {
		return nil, errors.New("encrypted admin response is too short")
	}
	salt, id, nonce := data[:saltLen], data[saltLen], data[saltLen+1:saltLen+1+nonceSize]
	s, err := stream(id, password, salt)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(s.DecryptReader(bytes.NewReader(data[saltLen+1+nonceSize:]), nonce, nil))
}

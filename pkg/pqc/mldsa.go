package pqc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Signature algorithm names, as stored with keys and shown to users.
const (
	AlgEd25519 = "ed25519"
	AlgMLDSA65 = "ml-dsa-65"
)

// MLDSASeedSize is the size of an ML-DSA-65 private key seed; the seed is what is stored.
const MLDSASeedSize = mldsa65.SeedSize

// MLDSAPublicKeySize and MLDSASignatureSize are the FIPS 204 sizes for ML-DSA-65.
const (
	MLDSAPublicKeySize = mldsa65.PublicKeySize
	MLDSASignatureSize = mldsa65.SignatureSize
)

// signingContext domain-separates AETHERION signatures (FIPS 204 context string).
var signingContext = []byte("aetherion")

// NewMLDSAKey creates a key and returns its seed and encoded public key.
func NewMLDSAKey() (seed, pub []byte, err error) {
	var s [mldsa65.SeedSize]byte
	if _, err := rand.Read(s[:]); err != nil {
		return nil, nil, err
	}
	pk, _ := mldsa65.NewKeyFromSeed(&s)
	b, err := pk.MarshalBinary()
	return s[:], b, err
}

// MLDSAKeyID names a public key: the algorithm and the first 8 bytes of its SHA-256.
func MLDSAKeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "mldsa65:" + hex.EncodeToString(sum[:8])
}

// SignMLDSA signs msg with the key derived from seed (hedged, randomized signing).
func SignMLDSA(seed, msg []byte) ([]byte, error) {
	if len(seed) != mldsa65.SeedSize {
		return nil, errors.New("ML-DSA-65 seed must be 32 bytes")
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	_, sk := mldsa65.NewKeyFromSeed(&s)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, signingContext, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

// VerifyMLDSA checks an ML-DSA-65 signature made by SignMLDSA.
func VerifyMLDSA(pub, msg, sig []byte) bool {
	var pk mldsa65.PublicKey
	if len(pub) != mldsa65.PublicKeySize || pk.UnmarshalBinary(pub) != nil {
		return false
	}
	return mldsa65.Verify(&pk, msg, signingContext, sig)
}

// IsMLDSAKeyID reports whether a key id names an ML-DSA-65 key.
func IsMLDSAKeyID(keyID string) bool { return len(keyID) > 8 && keyID[:8] == "mldsa65:" }

package extsdk

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// Digest is what a publisher signs: the package format, then the SHA-256 of the manifest, the
// module and the SBOM (empty when none), one per line.
func Digest(manifest, module, sbom []byte) string {
	h := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	d := sha256.Sum256([]byte("aetherion-extension-v1\n" + h(manifest) + "\n" + h(module) + "\n" + h(sbom) + "\n"))
	return "sha256:" + hex.EncodeToString(d[:])
}

// Sign signs a package with an Ed25519 private key and returns the base64 signature.
func Sign(priv ed25519.PrivateKey, manifest, module, sbom []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(Digest(manifest, module, sbom))))
}

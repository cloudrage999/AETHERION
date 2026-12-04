// Package attest implements the DSSE envelope (Dead Simple Signing Envelope, v1) and in-toto
// Statement v1 used by AETHERION for artifact attestations (CAP-SEC-024), so that anyone can
// verify an attestation offline with the organization's public key.
//
// Signatures are ed25519 over the DSSE pre-authentication encoding (PAE):
//
//	"DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
package attest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// PayloadType is the DSSE payload type of an in-toto statement.
const PayloadType = "application/vnd.in-toto+json"

// StatementType is the in-toto Statement v1 type.
const StatementType = "https://in-toto.io/Statement/v1"

// Well-known predicate types.
const (
	PredicateSLSAProvenance = "https://slsa.dev/provenance/v1"
	PredicateCycloneDX      = "https://cyclonedx.org/bom"
	PredicateSPDX           = "https://spdx.dev/Document"
	PredicateVulnScan       = "https://in-toto.io/attestation/vulns/v0.2"
)

// Subject identifies an artifact by name and digest.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Statement is an in-toto Statement v1.
type Statement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// Signature is one DSSE signature.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Envelope is a DSSE envelope.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// PAE returns the DSSE v1 pre-authentication encoding.
func PAE(payloadType string, body []byte) []byte {
	var b strings.Builder
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(body)))
	b.WriteByte(' ')
	b.Write(body)
	return []byte(b.String())
}

// NewStatement builds a statement for one subject. digest is "sha256:<hex>" or bare hex.
func NewStatement(name, digest, predicateType string, predicate any) (*Statement, error) {
	alg, hex, err := SplitDigest(digest)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(predicate)
	if err != nil {
		return nil, err
	}
	if predicateType == "" {
		return nil, errors.New("predicate type is required")
	}
	return &Statement{Type: StatementType, Subject: []Subject{{Name: name, Digest: map[string]string{alg: hex}}}, PredicateType: predicateType, Predicate: raw}, nil
}

// SplitDigest parses "alg:hex" (sha256 or sha512) or bare 64-character hex (sha256).
func SplitDigest(d string) (alg, hex string, err error) {
	alg, hex, ok := strings.Cut(strings.ToLower(strings.TrimSpace(d)), ":")
	if !ok {
		alg, hex = "sha256", alg
	}
	want := map[string]int{"sha256": 64, "sha512": 128}[alg]
	if want == 0 || len(hex) != want || strings.Trim(hex, "0123456789abcdef") != "" {
		return "", "", fmt.Errorf("digest must be sha256:<64 hex> or sha512:<128 hex>")
	}
	return alg, hex, nil
}

// SignFunc signs a message and returns the key id and signature.
type SignFunc func(msg []byte) (keyID string, sig []byte, err error)

// Sign wraps a statement in a signed DSSE envelope.
func Sign(st *Statement, sign SignFunc) (*Envelope, error) {
	body, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	keyID, sig, err := sign(PAE(PayloadType, body))
	if err != nil {
		return nil, err
	}
	return &Envelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(body),
		Signatures: []Signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}}}, nil
}

// Decode returns the statement inside an envelope without verifying it.
func (e *Envelope) Decode() (*Statement, []byte, error) {
	if e.PayloadType != PayloadType {
		return nil, nil, fmt.Errorf("unsupported payload type %q", e.PayloadType)
	}
	body, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("payload is not base64: %w", err)
	}
	var st Statement
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, nil, fmt.Errorf("payload is not an in-toto statement: %w", err)
	}
	if st.Type != StatementType {
		return nil, nil, fmt.Errorf("unsupported statement type %q", st.Type)
	}
	return &st, body, nil
}

// VerifyFunc checks one signature and reports whether it is valid.
type VerifyFunc func(keyID string, msg, sig []byte) (bool, error)

// Verify checks that at least one signature verifies and returns the statement.
func (e *Envelope) Verify(verify VerifyFunc) (*Statement, string, error) {
	st, body, err := e.Decode()
	if err != nil {
		return nil, "", err
	}
	msg := PAE(e.PayloadType, body)
	for _, s := range e.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		ok, err := verify(s.KeyID, msg, sig)
		if err != nil {
			return nil, "", err
		}
		if ok {
			return st, s.KeyID, nil
		}
	}
	return nil, "", errors.New("no valid signature")
}

// VerifyWithKey verifies an envelope with one ed25519 public key (offline verification).
func VerifyWithKey(e *Envelope, pub ed25519.PublicKey) (*Statement, error) {
	st, _, err := e.Verify(func(_ string, msg, sig []byte) (bool, error) { return ed25519.Verify(pub, msg, sig), nil })
	return st, err
}

// Covers reports whether a statement names the given digest as a subject.
func (st *Statement) Covers(digest string) bool {
	alg, hex, err := SplitDigest(digest)
	if err != nil {
		return false
	}
	for _, s := range st.Subject {
		if s.Digest[alg] == hex {
			return true
		}
	}
	return false
}

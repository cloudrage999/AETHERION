// Package auditexport writes and verifies AETHERION audit exports offline: JSON lines of hash
// chained audit entries followed by a signed manifest (CAP-SEC-010). It has no database or
// network dependency, so an auditor can verify an export with only the file.
package auditexport

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Format identifies the export format.
const Format = "aetherion.audit-export.v2"

// formatV1 exports hold only entries hashed without their request id.
const formatV1 = "aetherion.audit-export.v1"

// Entry is one exported audit record.
type Entry struct {
	Type        string         `json:"type"` // "entry"
	Seq         int64          `json:"seq"`
	TS          time.Time      `json:"ts"`
	Actor       string         `json:"actor"`
	ActorKind   string         `json:"actor_kind"`
	Action      string         `json:"action"`
	Target      string         `json:"target"`
	Outcome     string         `json:"outcome"`
	RequestID   string         `json:"request_id"`
	Payload     map[string]any `json:"payload"`
	PayloadHash string         `json:"payload_hash"`
	PrevHash    string         `json:"prev_hash"`
	EntryHash   string         `json:"entry_hash"`
}

// Manifest closes an export. Signature covers the manifest JSON with Signature empty.
type Manifest struct {
	Type          string    `json:"type"` // "manifest"
	Format        string    `json:"format"`
	TenantID      string    `json:"tenant_id"`
	FirstSeq      int64     `json:"first_seq"`
	LastSeq       int64     `json:"last_seq"`
	Count         int64     `json:"count"`
	PrevHash      string    `json:"prev_hash"`
	HeadHash      string    `json:"head_hash"`
	EntriesSHA256 string    `json:"entries_sha256"`
	ExportedAt    time.Time `json:"exported_at"`
	KeyID         string    `json:"key_id"`
	PublicKey     string    `json:"public_key"`
	Signature     string    `json:"signature"`
}

// SigningBytes is the message a manifest signature covers.
func (m Manifest) SigningBytes() []byte {
	m.Signature = ""
	b, _ := json.Marshal(m)
	return b
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// EntryHash computes the chained hash as the audit log did before EntryHashV2.
func EntryHash(prev string, seq int64, ts time.Time, actor, actorKind, action, target, outcome, payloadHash string) string {
	b, _ := json.Marshal([]any{prev, seq, ts.UTC().Format(time.RFC3339Nano), actor, actorKind, action, target, outcome, payloadHash})
	return sum(b)
}

// EntryHashV2 is EntryHash with the request id, which earlier entries left unprotected.
func EntryHashV2(prev string, seq int64, ts time.Time, actor, actorKind, action, target, outcome, payloadHash, requestID string) string {
	b, _ := json.Marshal([]any{"v2", prev, seq, ts.UTC().Format(time.RFC3339Nano), actor, actorKind, action, target, outcome, payloadHash, requestID})
	return sum(b)
}

// ValidEntry reports whether e carries the hash of its fields, in either form.
func ValidEntry(e *Entry) bool {
	return e.EntryHash == EntryHashV2(e.PrevHash, e.Seq, e.TS, e.Actor, e.ActorKind, e.Action, e.Target, e.Outcome, e.PayloadHash, e.RequestID) ||
		e.EntryHash == EntryHash(e.PrevHash, e.Seq, e.TS, e.Actor, e.ActorKind, e.Action, e.Target, e.Outcome, e.PayloadHash)
}

// PayloadHash hashes a payload in the audit log's canonical form.
func PayloadHash(p map[string]any) string {
	if p == nil {
		p = map[string]any{}
	}
	b, _ := json.Marshal(p)
	var norm any
	_ = json.Unmarshal(b, &norm)
	c, _ := json.Marshal(norm)
	return sum(c)
}

// Result is the outcome of verifying an export.
type Result struct {
	Valid     bool     `json:"valid"`
	Entries   int64    `json:"entries"`
	FirstSeq  int64    `json:"first_seq"`
	LastSeq   int64    `json:"last_seq"`
	HeadHash  string   `json:"head_hash"`
	KeyID     string   `json:"key_id"`
	Problems  []string `json:"problems"`
	Signature bool     `json:"signature_valid"`
}

// Verify re-hashes every entry, checks the chain links, the entries digest and the manifest
// signature against the embedded public key. trustedKey, when set, must match that key.
func Verify(r io.Reader, trustedKey []byte) (*Result, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	res := &Result{Problems: []string{}}
	digest := sha256.New()
	var prev string
	var man *Manifest
	first := true
	for sc.Scan() {
		line := sc.Bytes()
		var probe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(line, &probe); err != nil {
			return nil, fmt.Errorf("line %d is not JSON", res.Entries+1)
		}
		if probe.Type == "manifest" {
			man = &Manifest{}
			if err := json.Unmarshal(line, man); err != nil {
				return nil, err
			}
			break
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		digest.Write(line)
		digest.Write([]byte("\n"))
		if first {
			res.FirstSeq, prev, first = e.Seq, e.PrevHash, false
		}
		switch {
		case e.PrevHash != prev:
			res.Problems = append(res.Problems, fmt.Sprintf("seq %d: prev_hash does not link to the previous entry", e.Seq))
		case PayloadHash(e.Payload) != e.PayloadHash:
			res.Problems = append(res.Problems, fmt.Sprintf("seq %d: payload does not match payload_hash", e.Seq))
		case !ValidEntry(&e):
			res.Problems = append(res.Problems, fmt.Sprintf("seq %d: entry_hash mismatch", e.Seq))
		}
		if res.Entries > 0 && e.Seq != res.LastSeq+1 {
			res.Problems = append(res.Problems, fmt.Sprintf("sequence gap before %d", e.Seq))
		}
		prev, res.LastSeq, res.HeadHash = e.EntryHash, e.Seq, e.EntryHash
		res.Entries++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if man == nil {
		return nil, errors.New("export has no manifest; it may be truncated")
	}
	res.KeyID = man.KeyID
	if man.Format != Format && man.Format != formatV1 {
		res.Problems = append(res.Problems, "unknown format "+man.Format)
	}
	if man.Count != res.Entries || man.HeadHash != res.HeadHash || (res.Entries > 0 && (man.FirstSeq != res.FirstSeq || man.LastSeq != res.LastSeq)) {
		res.Problems = append(res.Problems, "manifest does not match the entries")
	}
	if hex.EncodeToString(digest.Sum(nil)) != man.EntriesSHA256 {
		res.Problems = append(res.Problems, "entries digest does not match the manifest")
	}
	pub, err1 := base64.StdEncoding.DecodeString(man.PublicKey)
	sig, err2 := base64.StdEncoding.DecodeString(man.Signature)
	if err1 == nil && err2 == nil && len(pub) == ed25519.PublicKeySize {
		res.Signature = ed25519.Verify(pub, man.SigningBytes(), sig)
	}
	if !res.Signature {
		res.Problems = append(res.Problems, "manifest signature does not verify")
	}
	if trustedKey != nil && string(trustedKey) != string(pub) {
		res.Problems = append(res.Problems, "manifest was signed by a key other than the trusted one")
	}
	res.Valid = len(res.Problems) == 0
	return res, nil
}

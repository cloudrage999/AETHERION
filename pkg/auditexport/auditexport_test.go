package auditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func build(t *testing.T, tamper bool) []byte {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var buf bytes.Buffer
	d := sha256.New()
	prev := strings.Repeat("0", 64)
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := int64(1); i <= 3; i++ {
		e := Entry{Type: "entry", Seq: i, TS: ts, Actor: "user:a", ActorKind: "user", Action: "x", Target: "t", Outcome: "success",
			Payload: map[string]any{"n": i}, PrevHash: prev}
		e.PayloadHash = PayloadHash(e.Payload)
		e.EntryHash = EntryHash(prev, i, ts, e.Actor, e.ActorKind, e.Action, e.Target, e.Outcome, e.PayloadHash)
		if tamper && i == 2 {
			e.Payload["n"] = 99
		}
		b, _ := json.Marshal(e)
		buf.Write(b)
		buf.WriteByte('\n')
		d.Write(b)
		d.Write([]byte("\n"))
		prev = e.EntryHash
	}
	m := Manifest{Type: "manifest", Format: Format, FirstSeq: 1, LastSeq: 3, Count: 3, HeadHash: prev, EntriesSHA256: hex.EncodeToString(d.Sum(nil)),
		KeyID: "k", PublicKey: base64.StdEncoding.EncodeToString(pub)}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m.SigningBytes()))
	b, _ := json.Marshal(m)
	buf.Write(b)
	return buf.Bytes()
}

func TestVerify(t *testing.T) {
	r, err := Verify(bytes.NewReader(build(t, false)), nil)
	if err != nil || !r.Valid || r.Entries != 3 {
		t.Fatalf("valid export: %+v %v", r, err)
	}
	r, _ = Verify(bytes.NewReader(build(t, true)), nil)
	if r.Valid {
		t.Fatal("tampered payload must fail")
	}
	data := build(t, false)
	if _, err := Verify(bytes.NewReader(data[:bytes.LastIndexByte(data, '\n')]), nil); err == nil {
		t.Fatal("truncated export must fail")
	}
}

// Entries of both forms verify, and a changed request id is noticed in the newer one.
func TestRequestIDIsProtected(t *testing.T) {
	e := Entry{Seq: 7, TS: time.Date(2026, 3, 1, 12, 0, 0, 123456000, time.UTC), Actor: "user:a", ActorKind: "user", Action: "x.y", Target: "t:1",
		Outcome: "success", PayloadHash: "abc", PrevHash: "p", RequestID: "r1"}
	e.EntryHash = EntryHash(e.PrevHash, e.Seq, e.TS, e.Actor, e.ActorKind, e.Action, e.Target, e.Outcome, e.PayloadHash)
	if !ValidEntry(&e) {
		t.Fatal("earlier entries must still verify")
	}
	e.EntryHash = EntryHashV2(e.PrevHash, e.Seq, e.TS, e.Actor, e.ActorKind, e.Action, e.Target, e.Outcome, e.PayloadHash, e.RequestID)
	if !ValidEntry(&e) {
		t.Fatal("new entries must verify")
	}
	e.RequestID = "r2"
	if ValidEntry(&e) {
		t.Fatal("a changed request id must be noticed")
	}
}

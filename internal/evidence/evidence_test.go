package evidence

import (
	"context"
	"os"
	"testing"
)

func TestFSStoreContentAddressingAndIntegrity(t *testing.T) {
	s := FSStore{Dir: t.TempDir()}
	tenant := "0190f1d2-0000-7000-8000-000000000001"
	sha, _, err := s.Put(context.Background(), tenant, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	sha2, _, _ := s.Put(context.Background(), tenant, []byte("hello"))
	if sha != sha2 {
		t.Fatal("same content must have same address")
	}
	b, err := s.Get(context.Background(), tenant, sha)
	if err != nil || string(b) != "hello" {
		t.Fatalf("get: %v %q", err, b)
	}
	if _, _, err := s.Put(context.Background(), "../escape", []byte("x")); err == nil {
		t.Fatal("path traversal tenant must be rejected")
	}
	// A crash left the file empty. Saving the same content again repairs it.
	p, _ := s.path(tenant, sha)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o440); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(context.Background(), tenant, sha); err == nil {
		t.Fatal("a damaged blob must not be served")
	}
	if _, _, err := s.Put(context.Background(), tenant, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if b, err := s.Get(context.Background(), tenant, sha); err != nil || string(b) != "hello" {
		t.Fatalf("after repair: %v %q", err, b)
	}
}

func TestBundleItemsVerifyIndependently(t *testing.T) {
	it, _ := NewItem("plan", map[string]any{"sql": "CREATE SCHEMA x"})
	b := &Bundle{Items: []BundleItem{it}}
	if bad := VerifyBundle(b); len(bad) != 0 {
		t.Fatalf("unexpected failures %v", bad)
	}
	b.Items[0].Body = []byte(`{"sql":"DROP SCHEMA x"}`)
	if bad := VerifyBundle(b); len(bad) != 1 {
		t.Fatal("tampered item must fail")
	}
}

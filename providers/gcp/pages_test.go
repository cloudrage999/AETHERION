package gcp

import (
	"strconv"
	"strings"
	"testing"
)

func TestPagesReadsAllOrFails(t *testing.T) {
	c := &client{project: "p"}
	for _, want := range []int{1, 25, maxPages} {
		n := 0
		if err := c.pages("/global/networks", func(path string) (string, error) {
			if (n > 0) != strings.Contains(path, "&pageToken="+strconv.Itoa(n)) {
				t.Fatalf("page %d asked with %s", n, path)
			}
			if n++; n < want {
				return strconv.Itoa(n), nil
			}
			return "", nil
		}); err != nil || n != want {
			t.Fatalf("read %d of %d pages: %v", n, want, err)
		}
	}
	if err := c.pages("/global/networks", func(string) (string, error) { return "more", nil }); err == nil {
		t.Fatal("a list cut at the limit was accepted as complete")
	}
}

package clip

import (
	"testing"
	"unicode/utf8"
)

func TestText(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"short", 10, "short"}, {"abcdef", 3, "abc"}, {"سلام", 3, "س"}, {"سلام", 4, "سل"}, {"a💩", 3, "a"}, {"x\xffy", 9, "xy"}, {"abc", 0, ""}} {
		if got := Text(c.in, c.n); got != c.want || !utf8.ValidString(got) {
			t.Errorf("Text(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

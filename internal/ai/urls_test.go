package ai

import "testing"

func TestURLArgumentsAreFound(t *testing.T) {
	for in, want := range map[string]int{
		"https://evil.example/x": 1, "HTTPS://evil.example": 1, " http://evil.example": 1, "ftp://evil.example/f": 1, "ws://evil.example": 1,
		"//evil.example/x": 1, "see https://docs.example for details": 0, "dir//file": 0, "plain": 0,
	} {
		var got []string
		urlsIn(map[string]any{"a": []any{in}}, &got)
		if len(got) != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}

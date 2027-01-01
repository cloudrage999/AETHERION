// Package clip shortens text for storage and display without cutting a letter in half. Slicing a
// string cuts between bytes, and a letter outside ASCII has several: half of one is invalid UTF-8,
// which PostgreSQL refuses together with the rest of the write.
package clip

import "strings"

// Text returns at most n bytes of s, ending at a whole letter, in valid UTF-8.
func Text(s string, n int) string {
	if len(s) > n {
		s = s[:max(n, 0)]
	}
	return strings.ToValidUTF8(s, "")
}

package api

import "time"

// SetStreamPing shortens the stream's access check for a test; call the result to restore it.
func SetStreamPing(d time.Duration) func() {
	old := streamPing
	streamPing = d
	return func() { streamPing = old }
}

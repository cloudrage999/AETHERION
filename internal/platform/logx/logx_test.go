package logx

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactsSensitiveAttributes(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{ReplaceAttr: redact}))
	l.Info("connect", "db_password", "hunter2", "api_token", "aet_x", "Authorization", "Bearer y", "target_dsn", "postgres://u:p@h/d", "user", "alice")
	out := buf.String()
	for _, leak := range []string{"hunter2", "aet_x", "Bearer y", "u:p@h"} {
		if strings.Contains(out, leak) {
			t.Fatalf("log leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "alice") || strings.Count(out, "[REDACTED]") != 4 {
		t.Fatalf("unexpected redaction: %s", out)
	}
}

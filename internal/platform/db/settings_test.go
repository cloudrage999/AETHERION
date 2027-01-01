package db

import (
	"context"
	"os"
	"strings"
	"testing"
)

// Every connection asks PostgreSQL to notice a vanished client soon, unless the URL says otherwise.
func TestConnectionsNoticeALostPeer(t *testing.T) {
	url := os.Getenv("AETHER_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AETHER_TEST_DATABASE_URL not set")
	}
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	d, err := Open(context.Background(), url+sep+"tcp_keepalives_idle=42", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for name, want := range map[string]string{"tcp_keepalives_idle": "42", "tcp_keepalives_interval": "5", "tcp_keepalives_count": "3", "tcp_user_timeout": "20000", "idle_in_transaction_session_timeout": "5min"} {
		var got string
		if err := d.Pool.QueryRow(context.Background(), `SELECT current_setting($1)`, name).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %q (%v), want %s", name, got, err, want)
		}
	}
}

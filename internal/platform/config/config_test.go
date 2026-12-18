package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func valid() *Config {
	return &Config{DatabaseURL: "postgres://x", WorkerToken: strings.Repeat("w", 32), MasterKey: make([]byte, 32), SessionTTL: time.Hour}
}

func TestValidateAcceptsMinimalConfig(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateMTLSOnlyNeedsNoToken(t *testing.T) {
	c := valid()
	c.WorkerToken, c.WorkerAuth, c.TLSCertFile, c.TLSKeyFile = "", "mtls", "/c.pem", "/k.pem"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateFailsFast(t *testing.T) {
	cases := map[string]func(*Config){
		"database":       func(c *Config) { c.DatabaseURL = "" },
		"worker token":   func(c *Config) { c.WorkerToken = "short" },
		"master key":     func(c *Config) { c.MasterKey = make([]byte, 16) },
		"bootstrap pair": func(c *Config) { c.BootstrapEmail = "a@b.c" },
		"weak bootstrap": func(c *Config) { c.BootstrapEmail, c.BootstrapPass = "a@b.c", "short" },
		"session ttl":    func(c *Config) { c.SessionTTL = time.Second },
		"worker auth":    func(c *Config) { c.WorkerAuth = "none" },
		"mtls no tls":    func(c *Config) { c.WorkerAuth, c.WorkerToken = "mtls", "" },
		"tls half":       func(c *Config) { c.TLSCertFile = "/c.pem" },
		"cert ttl":       func(c *Config) { c.WorkerCertTTL = time.Minute },
		"token mode": func(c *Config) {
			c.TLSCertFile, c.TLSKeyFile, c.WorkerAuth, c.WorkerToken = "/c", "/k", "mtls+token", ""
		},
	}
	for name, mut := range cases {
		c := valid()
		mut(c)
		if c.Validate() == nil {
			t.Errorf("%s: invalid config accepted", name)
		}
	}
}

func TestFileSecrets(t *testing.T) {
	dir := t.TempDir()
	write := func(name, v string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("AETHER_MASTER_KEY", "")
	t.Setenv("AETHER_WORKER_TOKEN", "")
	t.Setenv("AETHER_DATABASE_URL", "")
	t.Setenv("AETHER_MASTER_KEY_FILE", write("mk", strings.Repeat("ab", 32)+"\n"))
	t.Setenv("AETHER_WORKER_TOKEN_FILE", write("wt", strings.Repeat("t", 40)+"\r\n"))
	t.Setenv("AETHER_DATABASE_URL_FILE", write("db", "postgres://u:p@db:5432/a"))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.MasterKey) != 32 || c.WorkerToken != strings.Repeat("t", 40) || c.DatabaseURL != "postgres://u:p@db:5432/a" {
		t.Fatalf("file secrets not loaded: %d %q %q", len(c.MasterKey), c.WorkerToken, c.DatabaseURL)
	}
	t.Setenv("AETHER_WORKER_TOKEN", "x")
	t.Setenv("AETHER_WORKER_TOKEN_FILE", write("wt2", strings.Repeat("t", 40)))
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("both set: %v", err)
	}
	t.Setenv("AETHER_WORKER_TOKEN", "")
	t.Setenv("AETHER_WORKER_TOKEN_FILE", write("empty", "\n"))
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty file: %v", err)
	}
}

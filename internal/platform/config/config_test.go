package config

import (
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

func TestValidateFailsFast(t *testing.T) {
	cases := map[string]func(*Config){
		"database":       func(c *Config) { c.DatabaseURL = "" },
		"worker token":   func(c *Config) { c.WorkerToken = "short" },
		"master key":     func(c *Config) { c.MasterKey = make([]byte, 16) },
		"bootstrap pair": func(c *Config) { c.BootstrapEmail = "a@b.c" },
		"weak bootstrap": func(c *Config) { c.BootstrapEmail, c.BootstrapPass = "a@b.c", "short" },
		"session ttl":    func(c *Config) { c.SessionTTL = time.Second },
	}
	for name, mut := range cases {
		c := valid()
		mut(c)
		if c.Validate() == nil {
			t.Errorf("%s: invalid config accepted", name)
		}
	}
}

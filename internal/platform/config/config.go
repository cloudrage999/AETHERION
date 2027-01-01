// Package config loads and validates aetherd configuration from the environment.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the control-plane configuration.
type Config struct {
	Listen         string
	DatabaseURL    string
	DBMaxConns     int32
	CellID         string
	CellRegion     string
	BlobDir        string
	WebDir         string
	LogLevel       string
	LogFormat      string
	SessionTTL     time.Duration
	BootstrapEmail string
	BootstrapPass  string
	BootstrapOrg   string
	WorkerToken    string
	// MetricsToken is the bearer token /metrics asks for; empty leaves it open.
	MetricsToken       string
	MasterKey          []byte
	RateLimitPerMin    int
	AllowedOrigins     []string
	AIEnabled          bool
	DemoSeed           bool
	AllowNewerDatabase bool // start although a newer version migrated the database
	TTLReconcileSec    int
	BackupTickSec      int
	OpsTickSec         int
	ComplianceTickSec  int
	MaxInFlight        int // load shedding bound on concurrent requests
	OpenBaoAddr        string
	// ProviderPlugins and SecretPlugins list operator-installed plugin executables as JSON
	// (AETHER_PROVIDER_PLUGINS, AETHER_SECRET_PLUGINS), CAP-PRV-005 and CAP-SEC-015.
	ProviderPlugins string
	SecretPlugins   string
	PublicURL       string
	// DirectoryURL and DirectoryToken make this cell report to a global management plane
	// (CAP-DPL-007, CAP-DPL-008). The cell connects out; the plane never connects in.
	DirectoryURL     string
	DirectoryToken   string
	DirectoryEvery   time.Duration
	OpenBaoToken     string
	OpenBaoNamespace string
	// TLS (CAP-SEC-017/019): when both files are set aetherd serves HTTPS itself, which is
	// also what lets workers authenticate with client certificates.
	TLSCertFile string
	TLSKeyFile  string
	// WorkerAuth is how workers authenticate: "token" (the shared worker token), "mtls"
	// (workload certificates only) or "mtls+token" (either, for migrating).
	WorkerAuth string
	// KMSAllowHTTP accepts plain-http customer key services (BYOK); testing only.
	KMSAllowHTTP  bool
	WorkerCertTTL time.Duration
	// LicensePubKeys is a PEM file of the Ed25519 keys whose license documents are trusted
	// (CAP-ADM-005). Without it no subscription can be installed.
	LicensePubKeys string
}

// Load reads AETHER_* environment variables.
func Load() (*Config, error) {
	sec := map[string]string{}
	for _, k := range fileSecrets {
		v, err := SecretEnv(k)
		if err != nil {
			return nil, err
		}
		sec[k] = v
	}
	c := &Config{
		Listen:             env("AETHER_LISTEN", ":8080"),
		DatabaseURL:        or(sec["AETHER_DATABASE_URL"], "postgres://postgres:postgres@localhost:5432/aetherion?sslmode=disable"),
		DBMaxConns:         int32(envInt("AETHER_DB_MAX_CONNS", 20)),
		CellID:             env("AETHER_CELL_ID", "cell-local-1"),
		CellRegion:         env("AETHER_CELL_REGION", "local"),
		BlobDir:            env("AETHER_BLOB_DIR", ".data/blobs"),
		WebDir:             env("AETHER_WEB_DIR", "web/dist"),
		LogLevel:           env("AETHER_LOG_LEVEL", "info"),
		LogFormat:          env("AETHER_LOG_FORMAT", "json"),
		SessionTTL:         envDuration("AETHER_SESSION_TTL", 12*time.Hour),
		BootstrapEmail:     os.Getenv("AETHER_BOOTSTRAP_ADMIN_EMAIL"),
		BootstrapPass:      sec["AETHER_BOOTSTRAP_ADMIN_PASSWORD"],
		BootstrapOrg:       env("AETHER_BOOTSTRAP_ORG", "acme"),
		WorkerToken:        sec["AETHER_WORKER_TOKEN"],
		MetricsToken:       sec["AETHER_METRICS_TOKEN"],
		RateLimitPerMin:    envInt("AETHER_RATE_LIMIT_PER_MIN", 600),
		MaxInFlight:        envInt("AETHER_MAX_IN_FLIGHT", 512),
		OpenBaoAddr:        os.Getenv("AETHER_OPENBAO_ADDR"),
		ProviderPlugins:    os.Getenv("AETHER_PROVIDER_PLUGINS"),
		SecretPlugins:      os.Getenv("AETHER_SECRET_PLUGINS"),
		PublicURL:          os.Getenv("AETHER_PUBLIC_URL"),
		DirectoryURL:       os.Getenv("AETHER_DIRECTORY_URL"),
		DirectoryToken:     sec["AETHER_DIRECTORY_TOKEN"],
		DirectoryEvery:     envDuration("AETHER_DIRECTORY_EVERY", time.Minute),
		OpenBaoToken:       sec["AETHER_OPENBAO_TOKEN"],
		OpenBaoNamespace:   os.Getenv("AETHER_OPENBAO_NAMESPACE"),
		TLSCertFile:        os.Getenv("AETHER_TLS_CERT_FILE"),
		TLSKeyFile:         os.Getenv("AETHER_TLS_KEY_FILE"),
		WorkerAuth:         env("AETHER_WORKER_AUTH", "token"),
		LicensePubKeys:     os.Getenv("AETHER_LICENSE_PUBKEYS"),
		WorkerCertTTL:      envDuration("AETHER_WORKER_CERT_TTL", 24*time.Hour),
		AIEnabled:          env("AETHER_AI_ENABLED", "false") == "true",
		KMSAllowHTTP:       env("AETHER_KMS_ALLOW_HTTP", "false") == "true",
		DemoSeed:           env("AETHER_DEMO_SEED", "false") == "true",
		AllowNewerDatabase: env("AETHER_ALLOW_NEWER_DATABASE", "false") == "true",
		TTLReconcileSec:    envInt("AETHER_TTL_RECONCILE_SECONDS", 30),
		BackupTickSec:      envInt("AETHER_BACKUP_TICK_SECONDS", 30),
		OpsTickSec:         envInt("AETHER_OPS_TICK_SECONDS", 30),
		ComplianceTickSec:  envInt("AETHER_COMPLIANCE_TICK_SECONDS", 3600),
	}
	if o := os.Getenv("AETHER_ALLOWED_ORIGINS"); o != "" {
		c.AllowedOrigins = strings.Split(o, ",")
	}
	if k := sec["AETHER_MASTER_KEY"]; k != "" {
		b, err := hex.DecodeString(k)
		if err != nil {
			return nil, fmt.Errorf("AETHER_MASTER_KEY must be hex: %w", err)
		}
		c.MasterKey = b
	}
	return c, c.Validate()
}

// Validate checks invariants and fails fast at startup.
func (c *Config) Validate() error {
	var errs []error
	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("AETHER_DATABASE_URL is required"))
	}
	if c.WorkerAuth == "" {
		c.WorkerAuth = "token"
	}
	if c.WorkerCertTTL == 0 {
		c.WorkerCertTTL = 24 * time.Hour
	}
	switch c.WorkerAuth {
	case "token", "mtls+token":
		if len(c.WorkerToken) < 32 {
			errs = append(errs, errors.New("AETHER_WORKER_TOKEN must be set (>= 32 chars) so workers can authenticate"))
		}
	case "mtls":
	default:
		errs = append(errs, errors.New("AETHER_WORKER_AUTH must be token, mtls or mtls+token"))
	}
	if (c.DirectoryURL == "") != (c.DirectoryToken == "") {
		errs = append(errs, errors.New("set both AETHER_DIRECTORY_URL and AETHER_DIRECTORY_TOKEN (or _FILE), or neither"))
	}
	if c.DirectoryURL != "" && c.DirectoryEvery < 10*time.Second {
		errs = append(errs, errors.New("AETHER_DIRECTORY_EVERY must be at least 10s"))
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		errs = append(errs, errors.New("set both AETHER_TLS_CERT_FILE and AETHER_TLS_KEY_FILE, or neither"))
	}
	if c.WorkerAuth != "token" && c.TLSCertFile == "" {
		errs = append(errs, errors.New("AETHER_WORKER_AUTH=mtls needs aetherd to terminate TLS itself (AETHER_TLS_CERT_FILE and AETHER_TLS_KEY_FILE)"))
	}
	if c.WorkerCertTTL < 10*time.Minute || c.WorkerCertTTL > 7*24*time.Hour {
		errs = append(errs, errors.New("AETHER_WORKER_CERT_TTL must be between 10m and 168h"))
	}
	if len(c.MasterKey) != 32 {
		errs = append(errs, errors.New("AETHER_MASTER_KEY must be 64 hex chars (32 bytes) for the local secret store"))
	}
	if (c.BootstrapEmail == "") != (c.BootstrapPass == "") {
		errs = append(errs, errors.New("set both AETHER_BOOTSTRAP_ADMIN_EMAIL and AETHER_BOOTSTRAP_ADMIN_PASSWORD, or neither"))
	}
	if c.BootstrapPass != "" && len(c.BootstrapPass) < 12 {
		errs = append(errs, errors.New("AETHER_BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters"))
	}
	if c.SessionTTL < time.Minute || c.SessionTTL > 7*24*time.Hour {
		errs = append(errs, errors.New("AETHER_SESSION_TTL must be between 1m and 168h"))
	}
	return errors.Join(errs...)
}

// fileSecrets may be given as NAME_FILE (a path) instead of NAME, so container secrets and
// mounted files never have to pass through the process environment of the orchestrator.
var fileSecrets = []string{"AETHER_DATABASE_URL", "AETHER_MASTER_KEY", "AETHER_WORKER_TOKEN", "AETHER_METRICS_TOKEN", "AETHER_BOOTSTRAP_ADMIN_PASSWORD", "AETHER_OPENBAO_TOKEN", "AETHER_DIRECTORY_TOKEN"}

// SecretEnv returns NAME, or the contents of the file named by NAME_FILE (trailing newlines
// removed). Setting both, or pointing at an empty or unreadable file, is an error.
func SecretEnv(k string) (string, error) {
	path := os.Getenv(k + "_FILE")
	if path == "" {
		return os.Getenv(k), nil
	}
	if os.Getenv(k) != "" {
		return "", fmt.Errorf("set %s or %s_FILE, not both", k, k)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", k, err)
	}
	v := strings.TrimRight(string(b), "\r\n")
	if v == "" {
		return "", fmt.Errorf("%s_FILE: %s is empty", k, path)
	}
	return v, nil
}

func or(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

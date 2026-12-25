// Command aeth-worker is the AETHERION execution-plane worker.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"github.com/aetherion/aetherion/pkg/pqc"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aetherion/aetherion/internal/platform/config"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/worker"
	"github.com/aetherion/aetherion/pkg/egress"
	"github.com/aetherion/aetherion/pkg/forward"
	"github.com/aetherion/aetherion/pkg/plugin"
	"github.com/aetherion/aetherion/pkg/tracing"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	// aeth-worker forward LISTEN TARGET: the workspace port forwarder (CAP-DEV-007).
	if len(os.Args) == 4 && os.Args[1] == "forward" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ln, err := net.Listen("tcp", os.Args[2])
		if err == nil {
			err = forward.Serve(ctx, ln, os.Args[3])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// aeth-worker forward-token LISTEN TARGET: the forwarder for IDEs without a login of their
	// own (CAP-INT-088); the token comes from AETH_FORWARD_TOKEN.
	if len(os.Args) == 4 && os.Args[1] == "forward-token" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ln, err := net.Listen("tcp", os.Args[2])
		if err == nil {
			err = forward.ServeToken(ctx, ln, os.Args[3], os.Getenv("AETH_FORWARD_TOKEN"))
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// aeth-worker egress-gate LISTEN: the egress gate and secret broker of a sandboxed agent
	// run (CAP-AIF-009). Allowlist, broker token and granted secrets come from the
	// environment the worker set for this container; secret values are never logged.
	if len(os.Args) == 3 && os.Args[1] == "egress-gate" {
		netguard.Install(&netguard.Policy{Deny: netguard.DefaultDeny})
		var secrets map[string]string
		if raw := os.Getenv("AETH_GATE_SECRETS"); raw != "" {
			if err := json.Unmarshal([]byte(raw), &secrets); err != nil {
				fmt.Fprintln(os.Stderr, "AETH_GATE_SECRETS:", err)
				os.Exit(2)
			}
		}
		var allow []string
		if a := os.Getenv("AETH_GATE_ALLOW"); a != "" {
			allow = strings.Split(a, ",")
		}
		g := egress.New(egress.Config{Allow: allow, Token: os.Getenv("AETH_GATE_TOKEN"), Secrets: secrets, Log: os.Stdout, Dial: egress.NoLoopback(netguard.DialContext)})
		srv := &http.Server{Addr: os.Args[2], Handler: g, ReadHeaderTimeout: 10 * time.Second}
		ln, err := net.Listen("tcp", os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		// The worker waits for this line (stderr, so the decision log stays JSON) before it
		// starts the agent.
		fmt.Fprintln(os.Stderr, egress.ReadyLine)
		if err := srv.Serve(ln); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	token, err := config.SecretEnv("AETHER_WORKER_TOKEN")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var ident *worker.Identity
	var serverCAs *x509.CertPool
	if caFile := os.Getenv("AETHER_CONTROL_PLANE_CA_FILE"); caFile != "" {
		pemb, err := os.ReadFile(caFile)
		serverCAs = x509.NewCertPool()
		if err != nil || !serverCAs.AppendCertsFromPEM(pemb) {
			fmt.Fprintln(os.Stderr, "AETHER_CONTROL_PLANE_CA_FILE must be a readable PEM bundle")
			os.Exit(2)
		}
	}
	if dir := os.Getenv("AETHER_WORKER_IDENTITY_DIR"); dir != "" {
		// Workload identity (CAP-SEC-019): mTLS with a short-lived certificate instead of, or
		// alongside, the shared token.
		if os.Getenv("AETHER_WORKER_ID") == "" {
			fmt.Fprintln(os.Stderr, "AETHER_WORKER_IDENTITY_DIR needs a stable AETHER_WORKER_ID: the certificate names it")
			os.Exit(2)
		}
		ident = &worker.Identity{Dir: dir, EnrollToken: os.Getenv("AETHER_WORKER_ENROLL_TOKEN")}
		ident.ServerCAs = serverCAs
	} else if len(token) < 32 {
		fmt.Fprintln(os.Stderr, "set AETHER_WORKER_TOKEN (>= 32 chars) or AETHER_WORKER_IDENTITY_DIR")
		os.Exit(2)
	}
	// Egress policy (CAP-SEC-018): installed before any provider runs, for every connection
	// providers open. Metadata and link-local addresses are refused even without a list.
	allow, err := netguard.ParsePrefixes(os.Getenv("AETHER_WORKER_EGRESS_ALLOW"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "AETHER_WORKER_EGRESS_ALLOW:", err)
		os.Exit(2)
	}
	deny, err := netguard.ParsePrefixes(os.Getenv("AETHER_WORKER_EGRESS_DENY"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "AETHER_WORKER_EGRESS_DENY:", err)
		os.Exit(2)
	}
	netguard.Install(&netguard.Policy{Allow: allow, Deny: deny})
	pqMode, err := pqc.ParseMode(os.Getenv("AETHER_TLS_PQC"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "AETHER_TLS_PQC:", err)
		os.Exit(2)
	}
	conc, _ := strconv.Atoi(env("AETHER_WORKER_CONCURRENCY", "4"))
	host, _ := os.Hostname()
	cfg := worker.Config{
		ControlPlane: env("AETHER_CONTROL_PLANE_URL", "http://localhost:8080"),
		Token:        token,
		ID:           env("AETHER_WORKER_ID", host+"-"+ids.New()[24:]),
		Pools:        strings.Split(env("AETHER_WORKER_POOLS", "discovery,changes,backups,migrations,data,extensions,transfers,delivery"), ","),
		Concurrency:  conc,
		Identity:     ident,
		ServerCAs:    serverCAs,
		TLSPQC:       pqMode,
	}
	log := logx.New(env("AETHER_LOG_LEVEL", "info"), env("AETHER_LOG_FORMAT", "json")).With("worker_id", cfg.ID)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("aeth-worker started", "control_plane", cfg.ControlPlane, "pools", cfg.Pools, "concurrency", cfg.Concurrency, "egress_allow", len(allow), "egress_deny", len(deny))
	if len(allow) == 0 {
		log.Warn("no AETHER_WORKER_EGRESS_ALLOW: providers may reach any address except metadata and link-local; set an allowlist or a network policy")
	}
	tr, err := tracing.FromEnv(os.Getenv, "aeth-worker", "", map[string]string{"aetherion.worker.id": cfg.ID})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer tr.Shutdown()
	cfg.Tracer = tr
	reg := providers.Default()
	// Operator-installed provider plugins (CAP-PRV-005), the same list as the control plane's.
	specs, err := plugin.ParseSpecs(os.Getenv("AETHER_PROVIDER_PLUGINS"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	plugins, err := reg.LoadPlugins(ctx, specs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	for _, p := range plugins {
		defer p.Host.Close()
	}
	wk := worker.New(cfg, reg, log)
	for ident != nil {
		err := wk.EnsureIdentity(ctx)
		if err == nil {
			break
		}
		log.Error("workload identity", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
	// Temporal dispatch for large installations (CAP-KRN-005): jobs reach this worker through
	// a Temporal task queue instead of polling; the control plane still owns every lease.
	if hp := os.Getenv("AETHER_WORKER_TEMPORAL_HOSTPORT"); hp != "" {
		tc := worker.TemporalConfig{HostPort: hp, Namespace: env("AETHER_WORKER_TEMPORAL_NAMESPACE", "default"),
			TaskQueue: env("AETHER_WORKER_TEMPORAL_TASK_QUEUE", "aetherion-jobs"), Dispatch: os.Getenv("AETHER_WORKER_TEMPORAL_DISPATCH") == "true"}
		if ident != nil {
			go wk.RunIdentity(ctx)
		}
		log.Info("job dispatch through Temporal", "host_port", tc.HostPort, "namespace", tc.Namespace, "task_queue", tc.TaskQueue, "dispatcher", tc.Dispatch)
		if err := wk.RunTemporal(ctx, tc); err != nil {
			log.Error("temporal", "err", err)
			os.Exit(1)
		}
		log.Info("aeth-worker stopped")
		return
	}
	wk.Run(ctx)
	log.Info("aeth-worker stopped")
}

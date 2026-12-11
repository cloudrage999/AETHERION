// Command aeth-worker is the AETHERION execution-plane worker.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/worker"
	"github.com/aetherion/aetherion/pkg/forward"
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
	token := os.Getenv("AETHER_WORKER_TOKEN")
	if len(token) < 32 {
		fmt.Fprintln(os.Stderr, "AETHER_WORKER_TOKEN must be set (>= 32 chars)")
		os.Exit(2)
	}
	conc, _ := strconv.Atoi(env("AETHER_WORKER_CONCURRENCY", "4"))
	host, _ := os.Hostname()
	cfg := worker.Config{
		ControlPlane: env("AETHER_CONTROL_PLANE_URL", "http://localhost:8080"),
		Token:        token,
		ID:           env("AETHER_WORKER_ID", host+"-"+ids.New()[24:]),
		Pools:        strings.Split(env("AETHER_WORKER_POOLS", "discovery,changes,backups,migrations,data,extensions,transfers"), ","),
		Concurrency:  conc,
	}
	log := logx.New(env("AETHER_LOG_LEVEL", "info"), env("AETHER_LOG_FORMAT", "json")).With("worker_id", cfg.ID)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("aeth-worker started", "control_plane", cfg.ControlPlane, "pools", cfg.Pools, "concurrency", cfg.Concurrency)
	tr, err := tracing.FromEnv(os.Getenv, "aeth-worker", "", map[string]string{"aetherion.worker.id": cfg.ID})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer tr.Shutdown()
	cfg.Tracer = tr
	worker.New(cfg, providers.Default(), log).Run(ctx)
	log.Info("aeth-worker stopped")
}

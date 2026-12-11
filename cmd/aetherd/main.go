// Command aetherd is the AETHERION control plane.
//
//	aetherd            run migrations, bootstrap and serve
//	aetherd migrate    apply database migrations and exit
//	aetherd version    print version
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/api"
	"github.com/aetherion/aetherion/internal/app"
	"github.com/aetherion/aetherion/internal/platform/config"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/platform/tracing"
	"github.com/aetherion/aetherion/internal/pm"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("aetherd", api.Version)
		return
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration error:\n"+err.Error())
		os.Exit(2)
	}
	log := logx.New(cfg.LogLevel, cfg.LogFormat)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	d, err := db.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
	if err != nil {
		log.Error("database unavailable", "err", err)
		os.Exit(1)
	}
	defer d.Close()
	applied, err := d.Migrate(ctx)
	if err != nil {
		log.Error("migration failed", "err", err)
		os.Exit(1)
	}
	if len(applied) > 0 {
		log.Info("migrations applied", "versions", applied)
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		return
	}

	srv, err := app.Build(cfg, d, log)
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}
	if err := app.Bootstrap(ctx, srv); err != nil {
		log.Error("bootstrap failed", "err", err)
		os.Exit(1)
	}
	tr, err := tracing.FromEnv(os.Getenv, "aetherd", api.Version, map[string]string{"aetherion.cell": cfg.CellID})
	if err != nil {
		log.Error("tracing config", "err", err)
		os.Exit(1)
	}
	defer tr.Shutdown()
	srv.Tracer = tr
	go srv.Dispatcher.Run(ctx, 500*time.Millisecond)
	pm.AllowPrivateURLs = os.Getenv("AETHER_PM_ALLOW_PRIVATE_URLS") == "true"
	go srv.PM.RunDelivery(ctx, 10*time.Second)
	ai.AllowPrivateURLs = os.Getenv("AETHER_AI_ALLOW_PRIVATE_URLS") == "true"
	go srv.AI.RunHousekeeping(ctx, time.Minute, srv.Log.Error)
	if cfg.TTLReconcileSec > 0 {
		go srv.Environments.RunReconciler(ctx, time.Duration(cfg.TTLReconcileSec)*time.Second)
	}

	if cfg.BackupTickSec > 0 {
		go srv.Backups.RunScheduler(ctx, time.Duration(cfg.BackupTickSec)*time.Second)
		go srv.DR.RunScheduler(ctx, time.Duration(cfg.BackupTickSec)*time.Second)
		go srv.Remote.RunScheduler(ctx, 30*time.Second)
		go srv.Oracle.RunScheduler(ctx, 15*time.Minute)
		go srv.Memory.RunScheduler(ctx, time.Hour)
	}
	if cfg.OpsTickSec > 0 {
		go srv.Ops.RunTicker(ctx, time.Duration(cfg.OpsTickSec)*time.Second)
	}
	if cfg.ComplianceTickSec > 0 {
		go srv.Compliance.RunScheduler(ctx, time.Duration(cfg.ComplianceTickSec)*time.Second)
	}

	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() {
		log.Info("aetherd listening", "addr", cfg.Listen, "version", api.Version, "cell", cfg.CellID, "ai_enabled", cfg.AIEnabled)
		if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server failed", "err", err)
			stop()
		}
	}()
	<-ctx.Done()
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
}

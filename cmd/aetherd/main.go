// Command aetherd is the AETHERION control plane.
//
//	aetherd            run migrations, bootstrap and serve
//	aetherd migrate    apply database migrations and exit
//	aetherd reset-second-factor <email>
//	                   remove a lost second factor and end that person's sessions
//	aetherd version    print version
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/internal/platform/leader"
	"github.com/aetherion/aetherion/pkg/pqc"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/api"
	"github.com/aetherion/aetherion/internal/app"
	"github.com/aetherion/aetherion/internal/brokerage"
	"github.com/aetherion/aetherion/internal/celldir"
	"github.com/aetherion/aetherion/internal/compliance"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/events/bus"
	"github.com/aetherion/aetherion/internal/platform/config"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/pm"
	"github.com/aetherion/aetherion/pkg/tracing"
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
	if cfg.DirectoryURL != "" {
		if _, err := celldir.CheckDirectoryURL(cfg.DirectoryURL); err != nil {
			fmt.Fprintln(os.Stderr, "configuration error:\nAETHER_DIRECTORY_URL: "+err.Error())
			os.Exit(2)
		}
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
	d.AllowNewer = cfg.AllowNewerDatabase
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
	if err == nil && len(os.Args) == 3 && os.Args[1] == "reset-second-factor" {
		if err = srv.ResetSecondFactorAsOperator(ctx, os.Args[2]); err == nil {
			fmt.Println("second factor removed; the account can sign in with its password and should set up a new one")
			return
		}
	}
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
	if b, err := eventBus(ctx); err != nil {
		log.Error("event bus", "err", err)
		os.Exit(1)
	} else if b != nil {
		defer b.Close()
		srv.Dispatcher.UseBus(ctx, b)
		log.Info("event bus attached", "bus", b.Name())
	}
	go srv.Dispatcher.Run(ctx, 500*time.Millisecond)
	pm.AllowPrivateURLs = os.Getenv("AETHER_PM_ALLOW_PRIVATE_URLS") == "true"
	go srv.PM.RunDelivery(ctx, 10*time.Second)
	compliance.AllowPrivateStreams = os.Getenv("AETHER_AUDIT_STREAM_ALLOW_PRIVATE") == "true"
	ai.AllowPrivateURLs = os.Getenv("AETHER_AI_ALLOW_PRIVATE_URLS") == "true"
	brokerage.AllowPrivateFeeds = os.Getenv("AETHER_BROKERAGE_ALLOW_PRIVATE_FEEDS") == "true"
	// Replica-safe loops (rows claimed with FOR UPDATE SKIP LOCKED) run on every replica.
	if cfg.TTLReconcileSec > 0 {
		go srv.Environments.RunReconciler(ctx, time.Duration(cfg.TTLReconcileSec)*time.Second)
	}
	if cfg.OpsTickSec > 0 {
		go srv.Ops.RunTicker(ctx, time.Duration(cfg.OpsTickSec)*time.Second)
	}
	// Schedulers that must not run twice run only on the elected replica (CAP-DPL-003): with one
	// replica it always leads; with several, another takes over if the leader dies.
	el := &leader.Elector{Pool: srv.DB.Pool, Key: leader.Key, Log: log}
	srv.SchedulerLeader = el.Leading
	go el.Run(ctx, func(ctx context.Context) {
		go srv.AI.RunHousekeeping(ctx, time.Minute, srv.Log.Error)
		if cfg.OpsTickSec > 0 {
			go srv.FinOps.RunAutoRemediation(ctx, 5*time.Minute)
		}
		if cfg.BackupTickSec > 0 {
			go srv.Backups.RunScheduler(ctx, time.Duration(cfg.BackupTickSec)*time.Second)
			go srv.DR.RunScheduler(ctx, time.Duration(cfg.BackupTickSec)*time.Second)
			go srv.Remote.RunScheduler(ctx, 30*time.Second)
			go srv.Oracle.RunScheduler(ctx, 15*time.Minute)
			go srv.Memory.RunScheduler(ctx, time.Hour)
		}
		go srv.Workspaces.RunSweeper(ctx, time.Minute)
		go srv.Changes.RunWindows(ctx, 20*time.Second, log)
		go srv.Compliance.RunStreams(ctx, 5*time.Second)
		go srv.Updates.Run(ctx, 10*time.Second, log)
		go srv.Dispatcher.RunPrune(ctx, time.Hour)
		go srv.Discovery.RunScheduler(ctx, time.Minute, srv.Log)
		if cfg.ComplianceTickSec > 0 {
			go srv.Compliance.RunScheduler(ctx, time.Duration(cfg.ComplianceTickSec)*time.Second)
		}
		if cfg.DirectoryURL != "" {
			// One replica reports this cell to the global management plane (outbound only).
			go (&celldir.Reporter{Pool: srv.DB.Pool, CellID: cfg.CellID, Version: api.Version, URL: cfg.DirectoryURL,
				Token: cfg.DirectoryToken, Every: cfg.DirectoryEvery, Log: log}).Run(ctx)
		}
		<-ctx.Done()
	})

	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	if cfg.TLSCertFile != "" {
		// Serving TLS directly also lets workers authenticate with workload certificates.
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Error("load TLS certificate", "err", err)
			os.Exit(1)
		}
		if hs.TLSConfig, err = srv.TLSConfig(ctx, cert); err != nil {
			log.Error("workload CA", "err", err)
			os.Exit(1)
		}
		// Hybrid post-quantum key exchange (CAP-SEC-031): preferred by default, required on request.
		mode, err := pqc.ParseMode(os.Getenv("AETHER_TLS_PQC"))
		if err != nil {
			log.Error("AETHER_TLS_PQC", "err", err)
			os.Exit(1)
		}
		pqc.Configure(hs.TLSConfig, mode)
		srv.TLSPQC = mode
	}
	go func() {
		if cfg.MetricsToken == "" {
			log.Warn("/metrics is open to everyone who can reach this address; set AETHER_METRICS_TOKEN unless a proxy keeps it private")
		}
		log.Info("aetherd listening", "addr", cfg.Listen, "version", api.Version, "cell", cfg.CellID, "ai_enabled", cfg.AIEnabled,
			"tls", hs.TLSConfig != nil, "tls_pqc", srv.TLSPQC, "worker_auth", cfg.WorkerAuth)
		var err error
		if hs.TLSConfig != nil {
			err = hs.ListenAndServeTLS("", "")
		} else {
			err = hs.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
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

// eventBus builds the optional external broker from AETHER_EVENT_BUS (kafka | nats).
func eventBus(ctx context.Context) (events.Bus, error) {
	switch os.Getenv("AETHER_EVENT_BUS") {
	case "":
		return nil, nil
	case "kafka":
		topic := os.Getenv("AETHER_EVENT_BUS_TOPIC")
		if topic == "" {
			topic = "aetherion.events"
		}
		return bus.NewKafka(strings.Split(os.Getenv("AETHER_EVENT_BUS_KAFKA_BROKERS"), ","), topic)
	case "nats":
		prefix := os.Getenv("AETHER_EVENT_BUS_SUBJECT_PREFIX")
		if prefix == "" {
			prefix = "aetherion.events"
		}
		stream := os.Getenv("AETHER_EVENT_BUS_STREAM")
		if stream == "" {
			stream = "AETHERION_EVENTS"
		}
		return bus.NewNATS(ctx, os.Getenv("AETHER_EVENT_BUS_NATS_URL"), stream, prefix)
	}
	return nil, fmt.Errorf("AETHER_EVENT_BUS must be kafka or nats")
}

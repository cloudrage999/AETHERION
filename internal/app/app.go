// Package app composes the control plane: it wires every module into an api.Server.
package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/blueprints/examples"
	catalogdata "github.com/aetherion/aetherion/catalog"
	"github.com/aetherion/aetherion/internal/access"
	"github.com/aetherion/aetherion/internal/agentrun"
	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/aieval"
	"github.com/aetherion/aetherion/internal/analysis"
	"github.com/aetherion/aetherion/internal/api"
	"github.com/aetherion/aetherion/internal/artifactrepo"
	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authority"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/backup"
	"github.com/aetherion/aetherion/internal/benchmark"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/brokerage"
	"github.com/aetherion/aetherion/internal/catalog"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/chaos"
	"github.com/aetherion/aetherion/internal/cimig"
	"github.com/aetherion/aetherion/internal/coexist"
	"github.com/aetherion/aetherion/internal/compliance"
	"github.com/aetherion/aetherion/internal/dataexp"
	"github.com/aetherion/aetherion/internal/dataset"
	"github.com/aetherion/aetherion/internal/delivery"
	"github.com/aetherion/aetherion/internal/devportal"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/dnsmig"
	"github.com/aetherion/aetherion/internal/docbuild"
	"github.com/aetherion/aetherion/internal/dr"
	"github.com/aetherion/aetherion/internal/envguard"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/evidencevault"
	"github.com/aetherion/aetherion/internal/evolution"
	"github.com/aetherion/aetherion/internal/extensions"
	"github.com/aetherion/aetherion/internal/failover"
	"github.com/aetherion/aetherion/internal/federation"
	"github.com/aetherion/aetherion/internal/finops"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/intent"
	"github.com/aetherion/aetherion/internal/license"
	"github.com/aetherion/aetherion/internal/lineage"
	"github.com/aetherion/aetherion/internal/memory"
	"github.com/aetherion/aetherion/internal/migration"
	"github.com/aetherion/aetherion/internal/mlops"
	"github.com/aetherion/aetherion/internal/notify"
	"github.com/aetherion/aetherion/internal/observe"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/opskit"
	"github.com/aetherion/aetherion/internal/oracle"
	"github.com/aetherion/aetherion/internal/platform/config"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/pm"
	"github.com/aetherion/aetherion/internal/policy"
	"github.com/aetherion/aetherion/internal/preview"
	"github.com/aetherion/aetherion/internal/product"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/quality"
	"github.com/aetherion/aetherion/internal/readiness"
	"github.com/aetherion/aetherion/internal/relauthz"
	"github.com/aetherion/aetherion/internal/remote"
	"github.com/aetherion/aetherion/internal/repoinit"
	"github.com/aetherion/aetherion/internal/resource"
	"github.com/aetherion/aetherion/internal/secretmig"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/internal/selfservice"
	"github.com/aetherion/aetherion/internal/supplychain"
	"github.com/aetherion/aetherion/internal/tenancy"
	"github.com/aetherion/aetherion/internal/transfer"
	"github.com/aetherion/aetherion/internal/updates"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/internal/workimport"
	"github.com/aetherion/aetherion/internal/workload"
	"github.com/aetherion/aetherion/internal/workspace"
	"github.com/aetherion/aetherion/pkg/offline"
	"github.com/aetherion/aetherion/pkg/plugin"
)

// Build wires the server from config and an open database.
func Build(cfg *config.Config, d *db.DB, log *slog.Logger) (*api.Server, error) {
	cat, err := catalog.Parse(catalogdata.YAML)
	if err != nil {
		return nil, fmt.Errorf("embedded catalog: %w", err)
	}
	if err := cat.AttachVerification(catalogdata.Verification); err != nil {
		return nil, err
	}
	reg := providers.Default()
	// Operator-installed plugins (CAP-PRV-005): the control plane only reads their capabilities
	// and validates connection config through them; workers run their operations.
	pspecs, err := plugin.ParseSpecs(cfg.ProviderPlugins)
	if err != nil {
		return nil, err
	}
	if _, err := reg.LoadPlugins(context.Background(), pspecs); err != nil {
		return nil, err
	}
	eng := workflow.New(d)
	ev := &evidence.Service{Store: evidence.FSStore{Dir: cfg.BlobDir}}
	disc := &discovery.Service{DB: d, Engine: eng, Registry: reg, Evidence: ev}
	pol := &policy.Service{}
	chg := &change.Service{DB: d, Engine: eng, Registry: reg, Evidence: ev, Discovery: disc, Policy: authz.BuiltinEngine{}, Custom: pol}
	sec := &secrets.Service{DB: d, Key: cfg.MasterKey, KMSAllowHTTP: cfg.KMSAllowHTTP}
	if cfg.OpenBaoAddr != "" {
		sec.Vault = &secrets.OpenBao{Addr: cfg.OpenBaoAddr, Token: cfg.OpenBaoToken, Namespace: cfg.OpenBaoNamespace}
	}
	sspecs, err := plugin.ParseSpecs(cfg.SecretPlugins)
	if err != nil {
		return nil, err
	}
	if sec.Plugins, err = plugin.LoadSecretStores(context.Background(), sspecs); err != nil {
		return nil, err
	}
	bps := &blueprint.Service{DB: d, Registry: reg, Keys: sec}
	res := &resource.Service{DB: d}
	fin := &finops.Service{DB: d, Log: log}
	envs := &environment.Service{DB: d, Blueprints: bps, Changes: chg, Discovery: disc, Registry: reg, Evidence: ev, Resources: res, Budget: budgetGuard{fin}, Log: log}
	fin.TeardownEnvironment = func(ctx context.Context, tx pgx.Tx, tenantID, cellID, envID, actor, reason, requestID string) (string, error) {
		e, err := envs.Teardown(ctx, tx, tenantID, cellID, envID, actor, "system", reason, requestID)
		if err != nil {
			return "", err
		}
		return e.Status, nil
	}
	bk := &backup.Service{DB: d, Engine: eng, Registry: reg, Evidence: ev, Discovery: disc, Dir: cfg.BlobDir, Master: cfg.MasterKey, Log: log}
	bk.Register()
	mig := &migration.Service{DB: d, Engine: eng, Registry: reg, Evidence: ev, Discovery: disc, Log: log}
	mig.Register()
	disc.Register()
	chg.Register()
	dx := &dataexp.Service{DB: d, Engine: eng, Registry: reg}
	dx.Register()
	dsets := &dataset.Service{Engine: eng, Registry: reg, Discovery: disc, Evidence: ev}
	dsets.Register()
	envs.Register()
	fo := &failover.Service{DB: d, Changes: chg, Evidence: ev}
	fo.Register()
	disp := &events.Dispatcher{DB: d, Log: log}
	(&notify.Service{DB: d}).Register(disp)
	opsSvc := &ops.Service{DB: d, Evidence: ev, Log: log}
	drSvc := &dr.Service{DB: d, Evidence: ev, Backups: bk, Ops: opsSvc, Log: log}
	opsSvc.Register(disp)
	dp := &devportal.Service{DB: d}
	pmSvc := &pm.Service{DB: d, DevPortal: dp, Secrets: sec}
	wimp := &workimport.Service{Engine: eng, Registry: reg, Discovery: disc, Evidence: ev, PM: pmSvc}
	wimp.Register()
	pmSvc.Register(disp)
	sc := &supplychain.Service{DB: d, Evidence: ev, Blueprints: bps, Log: log}
	idn := &identity.Service{DB: d, Sealer: sec}
	qs := &quality.Service{DB: d, Evidence: ev, Log: log}
	ext := &extensions.Service{DB: d, Engine: eng, SupplyChain: sc, Secrets: sec}
	ext.Register(disp)
	comp := &compliance.Service{DB: d, Evidence: ev, Blueprints: bps, Ops: opsSvc, Log: log, Secrets: sec}
	trf := &transfer.Service{DB: d, Engine: eng, Discovery: disc, Registry: reg, Evidence: ev}
	lic := &license.Service{DB: d}
	if cfg.LicensePubKeys != "" {
		b, err := os.ReadFile(cfg.LicensePubKeys)
		if err != nil {
			return nil, fmt.Errorf("AETHER_LICENSE_PUBKEYS: %w", err)
		}
		if lic.Trusted, err = offline.ParsePublicKeys(b); err != nil {
			return nil, fmt.Errorf("AETHER_LICENSE_PUBKEYS: %w", err)
		}
	}
	trf.Register()
	obs := &observe.Service{Engine: eng, Discovery: disc}
	docs := &docbuild.Service{DB: d, Engine: eng, Discovery: disc, Evidence: ev, Dir: cfg.BlobDir}
	an := &analysis.Service{DB: d, Engine: eng, Discovery: disc, Registry: reg, Evidence: ev}
	an.Register()
	vault := &evidencevault.Service{DB: d, Engine: eng, Discovery: disc, Registry: reg, Evidence: ev}
	vault.Register()
	repoInits := &repoinit.Service{Engine: eng, Discovery: disc}
	repoInits.Register()
	smig := &secretmig.Service{DB: d, Engine: eng, Discovery: disc, Registry: reg, Secrets: sec}
	smig.Register()
	cx := &chaos.Service{DB: d, Engine: eng, Discovery: disc, Registry: reg, Evidence: ev}
	cx.Register()
	obs.Register()
	docs.Register()
	mlo := &mlops.Service{Engine: eng, Discovery: disc, Evidence: ev, Changes: chg}
	mlo.Register()
	bm := &benchmark.Service{DB: d, Engine: eng, Registry: reg}
	bm.Register()
	wsp := &workspace.Service{DB: d, Engine: eng, Registry: reg, Secrets: sec, Log: log}
	wsp.Register()
	dlv := &delivery.Service{DB: d, Engine: eng, Evidence: ev, Secrets: sec, Ops: opsSvc, SupplyChain: sc, Backups: bk, FinOps: fin, Quality: qs, Envs: envs, Log: log}
	envs.OnSettled = append(envs.OnSettled, dlv.OnEnvironmentSettled)
	dlv.Register()
	eg := &envguard.Service{Environments: envs, Changes: chg, Discovery: disc, FinOps: fin, Secrets: sec, Identity: idn}
	eg.Register()
	itn := &intent.Service{Blueprints: bps, Environments: envs, Changes: chg, Guardrails: eg, Discovery: disc, Registry: reg, Evidence: ev}
	itn.Register()
	arepo := &artifactrepo.Service{Discovery: disc, Changes: chg, SupplyChain: sc}
	dmig := &dnsmig.Service{Engine: eng, Registry: reg, Discovery: disc, Changes: chg, Evidence: ev}
	dmig.Register()
	cim := &cimig.Service{Engine: eng, Registry: reg, Discovery: disc, Changes: chg, Evidence: ev}
	cim.Register()
	aiSvc := &ai.Service{DB: d, Identity: idn, Secrets: sec}
	agr := &agentrun.Service{DB: d, Engine: eng, Registry: reg, Secrets: sec, AI: aiSvc}
	agr.Register()
	brk := &brokerage.Service{DB: d, Resources: res, Changes: chg}
	brk.Register()
	aev := &aieval.Service{DB: d, AI: aiSvc, Log: log}
	prod := &product.Service{Evidence: ev, Ops: opsSvc, Blueprints: bps, Environments: envs, Delivery: dlv, Workspaces: wsp,
		Data: &product.DataSetup{Engine: eng, Registry: reg, Discovery: disc}}
	prod.RegisterData()
	coex := &coexist.Service{Engine: eng, Registry: reg, Discovery: disc, Evidence: ev}
	coex.Register()
	return &api.Server{Cfg: cfg, DB: d, Log: log, Identity: idn, Engine: eng, Registry: reg, Evidence: ev,
		Secrets: sec, Discovery: disc, Changes: chg, Blueprints: bps, Environments: envs, Resources: res,
		Dispatcher: disp, Catalog: cat, Access: &access.Service{Evidence: ev}, FinOps: fin, Backups: bk, Migrations: mig, Ops: opsSvc, Compliance: comp, DR: drSvc, OpsKit: &opskit.Service{Ops: opsSvc, Backups: bk, DR: drSvc, Changes: chg}, Products: prod, SupplyChain: sc, Quality: qs, Federation: &federation.Service{DB: d, Identity: idn, Secrets: sec, SessionTTL: cfg.SessionTTL, Log: log}, Oracle: &oracle.Service{DB: d, Secrets: sec, Log: log}, Memory: &memory.Service{DB: d}, DevPortal: dp, Data: dx, PM: pmSvc, Extensions: ext, AI: aiSvc, Brokerage: brk, Transfers: trf, Benchmarks: bm, Workspaces: wsp, Workload: &workload.Service{DB: d, Sealer: sec, CellID: cfg.CellID, CertTTL: cfg.WorkerCertTTL}, Policies: pol, Authority: &authority.Service{Evidence: ev}, Updates: &updates.Service{DB: d, CellID: cfg.CellID, Version: api.Version}, Remote: &remote.Service{DB: d, Evidence: ev, Secrets: sec, Log: log}, Delivery: dlv, License: lic, Observe: obs, DocBuilds: docs, MLOps: mlo, Failover: fo, Analyses: an, Chaos: cx, Readiness: &readiness.Service{Evidence: ev, SupplyChain: sc}, SecretMigrations: smig, Previews: &preview.Service{Environments: envs}, EvidenceVault: vault, RelAuthz: &relauthz.Service{DB: d, Secrets: sec}, Lineage: &lineage.Service{}, RepoInits: repoInits, Datasets: dsets, WorkImports: wimp, SelfService: &selfservice.Service{Changes: chg, Environments: envs}, Evolution: &evolution.Service{}, EnvGuard: eg, Intents: itn, ArtifactRepos: arepo, DNSMigrations: dmig, CIMigrations: cim, AgentRuns: agr, AIEval: aev, Coexistence: coex, StartedAt: time.Now().UTC()}, nil
}

// Bootstrap registers the local cell and, when configured, the bootstrap admin and org.
func Bootstrap(ctx context.Context, s *api.Server) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		if err := tenancy.EnsureCell(ctx, tx, s.Cfg.CellID, s.Cfg.CellRegion); err != nil {
			return err
		}
		if s.Cfg.BootstrapEmail == "" {
			return nil
		}
		if _, err := s.Identity.FindUserByEmail(ctx, tx, s.Cfg.BootstrapEmail); err == nil {
			return nil // already bootstrapped; never reset an existing admin
		}
		u, err := s.Identity.CreateUser(ctx, tx, s.Cfg.BootstrapEmail, "Platform Administrator", s.Cfg.BootstrapPass, true)
		if err != nil {
			return fmt.Errorf("bootstrap admin: %w", err)
		}
		org, err := tenancy.CreateOrg(ctx, tx, s.Cfg.BootstrapOrg, "Default Organization", s.Cfg.CellID, u.ID)
		if err != nil {
			return fmt.Errorf("bootstrap org: %w", err)
		}
		// The organization made at bootstrap belongs to whoever runs the installation.
		for _, p := range secrets.SharedPatterns {
			if err := secrets.AddGrant(ctx, tx, org.ID, p, "organization of the installation's operator", "system:bootstrap"); err != nil {
				return err
			}
		}
		if _, err := audit.Append(ctx, tx, org.ID, org.CellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "platform.bootstrap",
			Target: "org:" + org.ID, Outcome: "success", Payload: map[string]any{"admin": u.Email}}); err != nil {
			return err
		}
		s.Log.Info("bootstrapped platform administrator and organization", "org", org.Slug)
		if s.Cfg.DemoSeed {
			if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id',$1,true)`, org.ID); err != nil {
				return err
			}
			c := &discovery.Connection{Name: "demo-platform (simulated)", Provider: "simulated", Config: map[string]any{"scenario": "shop"}, ManagementMode: "observed"}
			if err := s.Discovery.Create(ctx, tx, org.ID, org.CellID, c, "system"); err != nil {
				return err
			}
			if _, err := s.Discovery.Start(ctx, tx, org.ID, org.CellID, c, "system", "bootstrap"); err != nil {
				return err
			}
			if _, err := tenancy.CreateProject(ctx, tx, org.ID, org.CellID, "storefront", "Storefront", "Demo product built on the simulated platform", "user:"+u.Email); err != nil {
				return err
			}
			if err := seedBlueprints(ctx, tx, s, org.ID, org.CellID, u.ID, "user:"+u.Email); err != nil {
				return fmt.Errorf("seed blueprints: %w", err)
			}
		}
		return nil
	})
}

// seedBlueprints publishes the shipped example blueprints into a demo organization.
func seedBlueprints(ctx context.Context, tx pgx.Tx, s *api.Server, orgID, cellID, userID, actor string) error {
	files, err := fs.Glob(examples.FS, "*.yaml")
	if err != nil {
		return err
	}
	for _, f := range files {
		src, err := fs.ReadFile(examples.FS, f)
		if err != nil {
			return err
		}
		spec, digest, canon, err := s.Blueprints.Prepare(string(src), nil)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		b, err := s.Blueprints.Create(ctx, tx, orgID, cellID, userID, actor, spec, digest, canon, "bootstrap")
		if err != nil {
			return err
		}
		if _, err := s.Blueprints.Publish(ctx, tx, orgID, cellID, b.ID, userID, actor, "bootstrap"); err != nil {
			return err
		}
	}
	return nil
}

// budgetGuard adapts finops to the environment module's provisioning guard (CAP-FIN-004).
type budgetGuard struct{ f *finops.Service }

func (g budgetGuard) GuardProvision(ctx context.Context, tx pgx.Tx, project *string, items []environment.CostItem) (*environment.CostEstimate, error) {
	in := make([]finops.Item, len(items))
	for i, it := range items {
		in[i] = finops.Item{Resource: it.Resource, Provider: it.Provider, Operation: it.Operation}
	}
	e, err := g.f.CheckProvision(ctx, tx, project, in)
	if e == nil {
		return nil, err
	}
	var detail map[string]any
	if b, jerr := json.Marshal(e); jerr == nil {
		_ = json.Unmarshal(b, &detail)
	}
	return &environment.CostEstimate{Monthly: e.Monthly, Currency: e.Currency, Detail: detail}, err
}

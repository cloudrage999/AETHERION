// Package api exposes the public REST API (/api/v1), the worker API (/worker/v1) and
// operational endpoints. Every protected route authenticates, resolves the tenant,
// authorizes server-side and audits mutations.
package api

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"github.com/aetherion/aetherion/pkg/pqc"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/access"
	"github.com/aetherion/aetherion/internal/agentrun"
	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/aieval"
	"github.com/aetherion/aetherion/internal/analysis"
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
	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/license"
	"github.com/aetherion/aetherion/internal/lineage"
	"github.com/aetherion/aetherion/internal/memory"
	"github.com/aetherion/aetherion/internal/migration"
	"github.com/aetherion/aetherion/internal/mlops"
	"github.com/aetherion/aetherion/internal/nexus"
	"github.com/aetherion/aetherion/internal/observe"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/opskit"
	"github.com/aetherion/aetherion/internal/oracle"
	"github.com/aetherion/aetherion/internal/platform/config"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/platform/metrics"
	"github.com/aetherion/aetherion/internal/pm"
	"github.com/aetherion/aetherion/internal/policy"
	"github.com/aetherion/aetherion/internal/preview"
	"github.com/aetherion/aetherion/internal/product"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/quality"
	"github.com/aetherion/aetherion/internal/quota"
	"github.com/aetherion/aetherion/internal/readiness"
	"github.com/aetherion/aetherion/internal/reconcile"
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
	"github.com/aetherion/aetherion/pkg/tracing"
)

// Version is set at build time.
var Version = "0.1.0-dev"

// Server holds dependencies.
type Server struct {
	// SchedulerLeader reports whether this replica runs the singleton schedulers (nil: not elected).
	SchedulerLeader func() bool
	Cfg             *config.Config
	// TLSPQC is the post-quantum key exchange mode when aetherd serves TLS itself (CAP-SEC-031).
	TLSPQC           pqc.Mode
	DB               *db.DB
	share            orgShare
	streams          streamCount
	Log              *slog.Logger
	Identity         *identity.Service
	Engine           *workflow.Engine
	Registry         *providers.Registry
	Evidence         *evidence.Service
	Secrets          *secrets.Service
	Discovery        *discovery.Service
	Changes          *change.Service
	Blueprints       *blueprint.Service
	Environments     *environment.Service
	Resources        *resource.Service
	Dispatcher       *events.Dispatcher
	Catalog          *catalog.Catalog
	Access           *access.Service
	FinOps           *finops.Service
	Backups          *backup.Service
	Migrations       *migration.Service
	Ops              *ops.Service
	Compliance       *compliance.Service
	DR               *dr.Service
	OpsKit           *opskit.Service
	Products         *product.Service
	Datasets         *dataset.Service
	WorkImports      *workimport.Service
	SelfService      *selfservice.Service
	Evolution        *evolution.Service
	EnvGuard         *envguard.Service
	Intents          *intent.Service
	ArtifactRepos    *artifactrepo.Service
	DNSMigrations    *dnsmig.Service
	CIMigrations     *cimig.Service
	AgentRuns        *agentrun.Service
	AIEval           *aieval.Service
	Coexistence      *coexist.Service
	SupplyChain      *supplychain.Service
	Delivery         *delivery.Service
	Quality          *quality.Service
	Remote           *remote.Service
	Authority        *authority.Service
	Federation       *federation.Service
	Oracle           *oracle.Service
	Memory           *memory.Service
	DevPortal        *devportal.Service
	Data             *dataexp.Service
	PM               *pm.Service
	Extensions       *extensions.Service
	AI               *ai.Service
	Brokerage        *brokerage.Service
	Transfers        *transfer.Service
	License          *license.Service
	Updates          *updates.Service
	Observe          *observe.Service
	DocBuilds        *docbuild.Service
	MLOps            *mlops.Service
	Failover         *failover.Service
	Analyses         *analysis.Service
	Chaos            *chaos.Service
	Readiness        *readiness.Service
	SecretMigrations *secretmig.Service
	Previews         *preview.Service
	EvidenceVault    *evidencevault.Service
	RelAuthz         *relauthz.Service
	Lineage          *lineage.Service
	RepoInits        *repoinit.Service
	Benchmarks       *benchmark.Service
	Workspaces       *workspace.Service
	Workload         *workload.Service
	Policies         *policy.Service
	StartedAt        time.Time
	Tracer           *tracing.Tracer // optional OTLP trace export
}

type ctxKey int

const keyPrincipal ctxKey = 1

func principal(r *http.Request) *identity.Principal {
	p, _ := r.Context().Value(keyPrincipal).(*identity.Principal)
	return p
}

// Handler builds the full HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.HandleFunc("GET /metrics", s.metrics)

	// Public API.
	mux.HandleFunc("GET /api/v1/meta", s.meta)
	mux.HandleFunc("GET /api/v1/crypto", s.cryptoInfo)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/logout", s.authn(s.logout))
	mux.HandleFunc("POST /api/v1/auth/password", s.authn(s.changePassword))
	mux.HandleFunc("GET /api/v1/auth/second-factor", s.authn(s.getSecondFactor))
	mux.HandleFunc("POST /api/v1/auth/second-factor", s.authn(s.startSecondFactor))
	mux.HandleFunc("POST /api/v1/auth/second-factor/confirm", s.authn(s.confirmSecondFactor))
	mux.HandleFunc("POST /api/v1/auth/second-factor/recovery-codes", s.authn(s.renewRecoveryCodes))
	mux.HandleFunc("POST /api/v1/auth/second-factor/disable", s.authn(s.disableSecondFactor))
	mux.HandleFunc("POST /api/v1/platform/second-factor/reset", s.authn(s.resetSecondFactor))
	mux.HandleFunc("GET /api/v1/me", s.authn(s.me))
	mux.HandleFunc("GET /api/v1/me/sessions", s.authn(s.mySessions))
	mux.HandleFunc("DELETE /api/v1/me/sessions/{id}", s.authn(s.revokeMySession))
	mux.HandleFunc("POST /api/v1/me/sessions/revoke-others", s.authn(s.revokeOtherSessions))
	mux.HandleFunc("GET /api/v1/catalog", s.authn(s.catalog))
	mux.HandleFunc("GET /api/v1/catalog/maturity", s.authn(s.catalogMaturity))
	mux.HandleFunc("GET /api/v1/providers/scorecards", s.authn(s.providerScorecards))
	mux.HandleFunc("GET /api/v1/event-types", s.authn(s.listEventTypes))
	mux.HandleFunc("GET /api/v1/providers", s.authn(s.listProviders))
	mux.HandleFunc("GET /api/v1/orgs", s.authn(s.listOrgs))
	mux.HandleFunc("POST /api/v1/orgs", s.authn(s.createOrg))

	o := "/api/v1/orgs/{org}"
	mux.HandleFunc("GET "+o, s.authn(s.getOrg))
	mux.HandleFunc("PATCH "+o, s.authn(s.updateOrg))
	mux.HandleFunc("GET "+o+"/summary", s.authn(s.summary))
	mux.HandleFunc("GET "+o+"/attention", s.authn(s.listAttention))
	mux.HandleFunc("GET "+o+"/maintenance-windows", s.authn(s.listWindows))
	mux.HandleFunc("POST "+o+"/maintenance-windows", s.authn(s.createWindow))
	mux.HandleFunc("POST "+o+"/maintenance-windows/{id}/end", s.authn(s.endWindow))
	mux.HandleFunc("POST "+o+"/changes/{id}/start-now", s.authn(s.startChangeNow))
	mux.HandleFunc("GET "+o+"/stand-ins", s.authn(s.listStandIns))
	mux.HandleFunc("POST "+o+"/stand-ins", s.authn(s.createStandIn))
	mux.HandleFunc("POST "+o+"/stand-ins/{id}/end", s.authn(s.endStandIn))
	mux.HandleFunc("GET "+o+"/emergency-members", s.authn(s.listEmergencyMembers))
	mux.HandleFunc("PUT "+o+"/emergency-members/{id}", s.authn(s.putEmergencyMember))
	mux.HandleFunc("DELETE "+o+"/emergency-members/{id}", s.authn(s.removeEmergencyMember))
	mux.HandleFunc("GET "+o+"/emergency-access", s.authn(s.listEmergencies))
	mux.HandleFunc("POST "+o+"/emergency-access", s.authn(s.takeEmergency))
	mux.HandleFunc("GET "+o+"/emergency-access/{id}", s.authn(s.getEmergency))
	mux.HandleFunc("POST "+o+"/emergency-access/{id}/decide", s.authn(s.decideEmergency))
	mux.HandleFunc("POST "+o+"/emergency-access/{id}/end", s.authn(s.endEmergency))
	mux.HandleFunc("POST "+o+"/emergency-access/{id}/review", s.authn(s.reviewEmergency))
	mux.HandleFunc("GET "+o+"/audit/streams", s.authn(s.listAuditStreams))
	mux.HandleFunc("POST "+o+"/audit/streams", s.authn(s.createAuditStream))
	mux.HandleFunc("PATCH "+o+"/audit/streams/{id}", s.authn(s.setAuditStream))
	mux.HandleFunc("DELETE "+o+"/audit/streams/{id}", s.authn(s.deleteAuditStream))
	mux.HandleFunc("GET "+o+"/change-freezes", s.authn(s.listFreezes))
	mux.HandleFunc("POST "+o+"/change-freezes", s.authn(s.createFreeze))
	mux.HandleFunc("POST "+o+"/change-freezes/{id}/end", s.authn(s.endFreeze))
	mux.HandleFunc("GET "+o+"/settings", s.authn(s.getSettings))
	mux.HandleFunc("PUT "+o+"/settings", s.authn(s.putSettings))
	mux.HandleFunc("PATCH "+o+"/members/{user_id}", s.authn(s.updateMember))
	mux.HandleFunc("DELETE "+o+"/members/{user_id}", s.authn(s.removeMember))
	mux.HandleFunc("POST "+o+"/members/{user_id}/revoke-sessions", s.authn(s.revokeMemberSessions))
	mux.HandleFunc("POST "+o+"/members/{user_id}/offboard", s.authn(s.offboardMember))
	mux.HandleFunc("GET "+o+"/projects/{id}", s.authn(s.getProject))
	mux.HandleFunc("PATCH "+o+"/projects/{id}", s.authn(s.updateProject))
	mux.HandleFunc("PUT "+o+"/projects/{id}/members/{user_id}", s.authn(s.putProjectMember))
	mux.HandleFunc("DELETE "+o+"/projects/{id}/members/{user_id}", s.authn(s.deleteProjectMember))
	mux.HandleFunc("POST "+o+"/tokens/delegate", s.authn(s.delegateToken))
	mux.HandleFunc("GET "+o+"/service-accounts", s.authn(s.listServiceAccounts))
	mux.HandleFunc("POST "+o+"/service-accounts", s.authn(s.createServiceAccount))
	mux.HandleFunc("POST "+o+"/service-accounts/{id}/tokens", s.authn(s.createServiceToken))
	mux.HandleFunc("DELETE "+o+"/service-accounts/{id}/tokens/{token_id}", s.authn(s.revokeServiceToken))
	mux.HandleFunc("POST "+o+"/service-accounts/{id}/disable", s.authn(s.disableServiceAccount))
	mux.HandleFunc("GET "+o+"/notifications", s.authn(s.listNotifications))
	mux.HandleFunc("POST "+o+"/notifications/read-all", s.authn(s.readNotification))
	mux.HandleFunc("POST "+o+"/notifications/{id}/read", s.authn(s.readNotification))
	mux.HandleFunc("GET "+o+"/activity", s.authn(s.activityFeed))
	mux.HandleFunc("GET "+o+"/access-reviews", s.authn(s.listAccessReviews))
	mux.HandleFunc("POST "+o+"/access-reviews", s.authn(s.startAccessReview))
	mux.HandleFunc("GET "+o+"/access-reviews/{id}", s.authn(s.getAccessReview))
	mux.HandleFunc("POST "+o+"/access-reviews/{id}/items/{item_id}/decide", s.authn(s.decideAccessItem))
	mux.HandleFunc("POST "+o+"/access-reviews/{id}/complete", s.authn(s.completeAccessReview))
	mux.HandleFunc("GET "+o+"/diagnostics", s.authn(s.diagnostics))
	mux.HandleFunc("GET "+o+"/members", s.authn(s.listMembers))
	mux.HandleFunc("POST "+o+"/members", s.authn(s.addMember))
	mux.HandleFunc("GET "+o+"/projects", s.authn(s.listProjects))
	mux.HandleFunc("POST "+o+"/projects", s.authn(s.createProject))
	mux.HandleFunc("GET "+o+"/tokens", s.authn(s.listTokens))
	mux.HandleFunc("POST "+o+"/tokens", s.authn(s.createToken))
	mux.HandleFunc("DELETE "+o+"/tokens/{id}", s.authn(s.revokeToken))
	mux.HandleFunc("POST "+o+"/secrets", s.authn(s.putSecret))
	mux.HandleFunc("GET "+o+"/quotas", s.authn(s.orgQuotas))
	mux.HandleFunc("PUT /api/v1/platform/orgs/{org}/quotas", s.authn(s.setOrgQuotas))
	mux.HandleFunc("GET /api/v1/platform/cells", s.authn(s.listCells))
	mux.HandleFunc("GET /api/v1/platform/directory/cells", s.authn(s.listDirectoryCells))
	mux.HandleFunc("POST /api/v1/platform/directory/cells", s.authn(s.registerDirectoryCell))
	mux.HandleFunc("GET /api/v1/platform/directory/cells/{id}", s.authn(s.directoryCell))
	mux.HandleFunc("POST /api/v1/platform/directory/cells/{id}/token", s.authn(s.rotateDirectoryToken))
	mux.HandleFunc("POST /api/v1/platform/directory/cells/{id}/retire", s.authn(s.retireDirectoryCell))
	mux.HandleFunc("POST /api/v1/directory/report", s.directoryReport)
	mux.HandleFunc("GET /api/v1/directory/route/{org}", s.directoryRoute)
	mux.HandleFunc("PUT /api/v1/platform/cells/{id}", s.authn(s.putCell))
	mux.HandleFunc("GET /api/v1/platform/orgs/{org}/placement", s.authn(s.getPlacement))
	mux.HandleFunc("PUT /api/v1/platform/orgs/{org}/residency", s.authn(s.putResidency))
	mux.HandleFunc("POST /api/v1/platform/orgs/{org}/placement/plan", s.authn(s.planMove))
	mux.HandleFunc("POST /api/v1/platform/orgs/{org}/placement/move", s.authn(s.moveOrg))
	mux.HandleFunc("GET "+o+"/kms", s.authn(s.getKMS))
	mux.HandleFunc("PUT "+o+"/kms", s.authn(s.putKMS))
	mux.HandleFunc("DELETE "+o+"/kms", s.authn(s.deleteKMS))
	mux.HandleFunc("POST "+o+"/kms/rotate", s.authn(s.rotateKMS))
	mux.HandleFunc("GET "+o+"/connections", s.authn(s.listConnections))
	mux.HandleFunc("POST "+o+"/connections", s.authn(s.createConnection))
	mux.HandleFunc("POST "+o+"/connections/test", s.authn(s.testConnection))
	mux.HandleFunc("GET "+o+"/connections/{id}", s.authn(s.getConnection))
	mux.HandleFunc("GET "+o+"/certificates", s.authn(s.listCertificates))
	mux.HandleFunc("POST "+o+"/connections/{id}/discover", s.authn(s.discover))
	mux.HandleFunc("PATCH "+o+"/connections/{id}", s.authn(s.updateConnection))
	mux.HandleFunc("POST "+o+"/connections/{id}/retire", s.authn(s.retireConnection))
	mux.HandleFunc("GET "+o+"/entities", s.authn(s.listEntities))
	mux.HandleFunc("GET "+o+"/canonical/kinds", s.authn(s.canonicalKinds))
	mux.HandleFunc("GET "+o+"/canonical/kinds/{kind}", s.authn(s.canonicalEntities))
	mux.HandleFunc("GET "+o+"/entities/{id}", s.authn(s.getEntity))
	mux.HandleFunc("GET "+o+"/entities/{id}/history", s.authn(s.entityHistory))
	mux.HandleFunc("GET "+o+"/entities/{id}/impact", s.authn(s.entityImpact))
	mux.HandleFunc("GET "+o+"/graph", s.authn(s.graph))
	mux.HandleFunc("GET "+o+"/graph/health", s.authn(s.graphHealth))
	mux.HandleFunc("POST "+o+"/graph/what-if", s.authn(s.whatIf))
	mux.HandleFunc("GET "+o+"/resilience/scenarios", s.authn(s.listScenarios))
	mux.HandleFunc("POST "+o+"/resilience/scenarios", s.authn(s.createScenario))
	mux.HandleFunc("POST "+o+"/resilience/scenarios/{id}/run", s.authn(s.runScenario))
	mux.HandleFunc("DELETE "+o+"/resilience/scenarios/{id}", s.authn(s.deleteScenario))
	mux.HandleFunc("GET "+o+"/entities/{id}/governance", s.authn(s.getGovernance))
	mux.HandleFunc("PATCH "+o+"/entities/{id}", s.authn(s.governEntity))
	mux.HandleFunc("POST "+o+"/entities/{id}/remediate", s.authn(s.remediateEntity))
	mux.HandleFunc("GET "+o+"/entity-types", s.authn(s.listEntityTypes))
	mux.HandleFunc("GET "+o+"/drift", s.authn(s.listDrift))
	mux.HandleFunc("GET "+o+"/retention-policies", s.authn(s.listRetention))
	mux.HandleFunc("PUT "+o+"/retention-policies", s.authn(s.putRetention))
	mux.HandleFunc("POST "+o+"/retention-policies/apply", s.authn(s.applyRetention))
	mux.HandleFunc("GET "+o+"/changes", s.authn(s.listChanges))
	mux.HandleFunc("POST "+o+"/changes", s.authn(s.createChange))
	mux.HandleFunc("GET "+o+"/changes/{id}", s.authn(s.getChange))
	mux.HandleFunc("POST "+o+"/changes/{id}/approve", s.authn(s.decide("approve")))
	mux.HandleFunc("POST "+o+"/changes/{id}/reject", s.authn(s.decide("reject")))
	mux.HandleFunc("POST "+o+"/changes/{id}/cancel", s.authn(s.cancelChange))
	mux.HandleFunc("GET "+o+"/changes/{id}/undo", s.authn(s.getUndo))
	mux.HandleFunc("POST "+o+"/changes/{id}/undo", s.authn(s.undoChange))
	mux.HandleFunc("GET "+o+"/workflows", s.authn(s.listRuns))
	mux.HandleFunc("GET "+o+"/workflows/{id}", s.authn(s.getRun))
	mux.HandleFunc("GET "+o+"/dead-letters", s.authn(s.listDeadLetters))
	mux.HandleFunc("POST "+o+"/dead-letters/{id}/replay", s.authn(s.replayDeadLetter))
	mux.HandleFunc("GET "+o+"/dead-events", s.authn(s.listDeadEvents))
	mux.HandleFunc("POST "+o+"/dead-events/retry", s.authn(s.retryDeadEvents))
	mux.HandleFunc("GET "+o+"/change-ledger", s.authn(s.changeLedger))
	mux.HandleFunc("GET "+o+"/change-ledger/verify", s.authn(s.verifyChangeLedger))
	mux.HandleFunc("GET "+o+"/audit", s.authn(s.listAudit))
	mux.HandleFunc("GET "+o+"/audit/verify", s.authn(s.verifyAudit))
	mux.HandleFunc("GET "+o+"/evidence", s.authn(s.listEvidence))
	mux.HandleFunc("GET "+o+"/evidence/{id}", s.authn(s.getEvidence))
	mux.HandleFunc("GET "+o+"/evidence/{id}/download", s.authn(s.downloadEvidence))
	mux.HandleFunc("POST "+o+"/policy/simulate", s.authn(s.simulatePolicy))
	mux.HandleFunc("GET "+o+"/change-policies", s.authn(s.listChangePolicies))
	mux.HandleFunc("POST "+o+"/change-policies", s.authn(s.createChangePolicy))
	mux.HandleFunc("POST "+o+"/change-policies/check", s.authn(s.checkChangePolicy))
	mux.HandleFunc("POST "+o+"/change-policies/replay", s.authn(s.replayChangePolicy))
	mux.HandleFunc("GET "+o+"/change-policies/{id}", s.authn(s.getChangePolicy))
	mux.HandleFunc("PUT "+o+"/change-policies/{id}", s.authn(s.updateChangePolicy))
	mux.HandleFunc("DELETE "+o+"/change-policies/{id}", s.authn(s.deleteChangePolicy))
	mux.HandleFunc("GET "+o+"/blueprints", s.authn(s.listBlueprints))
	mux.HandleFunc("POST "+o+"/blueprints", s.authn(s.createBlueprint))
	mux.HandleFunc("POST "+o+"/blueprints/validate", s.authn(s.validateBlueprint))
	mux.HandleFunc("GET "+o+"/blueprints/{id}", s.authn(s.getBlueprint))
	mux.HandleFunc("PUT "+o+"/blueprints/{id}", s.authn(s.updateBlueprint))
	mux.HandleFunc("POST "+o+"/blueprints/{id}/publish", s.authn(s.publishBlueprint))
	mux.HandleFunc("POST "+o+"/blueprints/{id}/retire", s.authn(s.retireBlueprint))
	mux.HandleFunc("GET "+o+"/blueprints/{id}/verify", s.authn(s.verifyBlueprint))
	mux.HandleFunc("GET "+o+"/signing-keys", s.authn(s.listSigningKeys))
	mux.HandleFunc("GET "+o+"/blueprints/{id}/tests", s.authn(s.listBlueprintTests))
	mux.HandleFunc("POST "+o+"/blueprints/{id}/tests", s.authn(s.startBlueprintTest))
	mux.HandleFunc("GET "+o+"/environments", s.authn(s.listEnvironments))
	mux.HandleFunc("POST "+o+"/environments", s.authn(s.createEnvironment))
	mux.HandleFunc("POST "+o+"/environments/custom", s.authn(s.createCustomEnvironment))
	mux.HandleFunc("GET "+o+"/environments/{id}/members", s.authn(s.listEnvironmentMembers))
	mux.HandleFunc("POST "+o+"/environments/{id}/members", s.authn(s.addEnvironmentMember))
	mux.HandleFunc("DELETE "+o+"/environments/{id}/members/{mid}", s.authn(s.removeEnvironmentMember))
	mux.HandleFunc("GET "+o+"/environments/{id}", s.authn(s.getEnvironment))
	mux.HandleFunc("POST "+o+"/environments/{id}/teardown", s.authn(s.teardownEnvironment))
	mux.HandleFunc("POST "+o+"/environments/{id}/extend", s.authn(s.extendEnvironment))
	mux.HandleFunc("POST "+o+"/environments/{id}/promote", s.authn(s.promoteEnvironment))
	mux.HandleFunc("POST "+o+"/environments/{id}/upgrade", s.authn(s.upgradeEnvironment))
	mux.HandleFunc("POST "+o+"/environments/{id}/rollback", s.authn(s.rollbackEnvironment))
	mux.HandleFunc("POST "+o+"/environments/{id}/rehearsals", s.authn(s.startRehearsal))
	mux.HandleFunc("GET "+o+"/environments/{id}/rehearsals", s.authn(s.listRehearsals))
	mux.HandleFunc("GET "+o+"/rehearsals/{id}", s.authn(s.getRehearsal))
	mux.HandleFunc("GET "+o+"/environments/{id}/revisions", s.authn(s.environmentRevisions))
	mux.HandleFunc("GET "+o+"/environment-orphans", s.authn(s.listOrphans))
	mux.HandleFunc("GET "+o+"/promotion-rules", s.authn(s.listPromotionRules))
	mux.HandleFunc("POST "+o+"/promotion-rules", s.authn(s.createPromotionRule))
	mux.HandleFunc("DELETE "+o+"/promotion-rules/{id}", s.authn(s.deletePromotionRule))
	mux.HandleFunc("GET "+o+"/environment-quotas", s.authn(s.listQuotas))
	mux.HandleFunc("GET "+o+"/resources", s.authn(s.listResources))
	mux.HandleFunc("POST "+o+"/resources", s.authn(s.onboardResource))
	mux.HandleFunc("GET "+o+"/resources/{id}", s.authn(s.getResource))
	mux.HandleFunc("POST "+o+"/resources/{id}/retire", s.authn(s.retireResource))
	mux.HandleFunc("POST "+o+"/resources/{id}/allocations", s.authn(s.requestAllocation))
	mux.HandleFunc("GET "+o+"/resource-allocations", s.authn(s.listAllocations))
	mux.HandleFunc("GET "+o+"/provider-workspace", s.authn(s.providerWorkspace))
	mux.HandleFunc("GET "+o+"/resource-commitments", s.authn(s.listCommitments))
	mux.HandleFunc("POST "+o+"/resource-commitments", s.authn(s.addCommitment))
	mux.HandleFunc("POST "+o+"/resource-allocations/{id}/approve", s.authn(s.approveAllocation))
	mux.HandleFunc("POST "+o+"/resource-allocations/{id}/reject", s.authn(s.rejectAllocation))
	mux.HandleFunc("POST "+o+"/resource-allocations/{id}/reclaim", s.authn(s.reclaimAllocation))
	mux.HandleFunc("POST "+o+"/environment-quotas", s.authn(s.createQuota))
	mux.HandleFunc("DELETE "+o+"/environment-quotas/{id}", s.authn(s.deleteQuota))
	mux.HandleFunc("POST "+o+"/costs/import", s.authn(s.importCosts))
	mux.HandleFunc("GET "+o+"/costs/imports", s.authn(s.listCostImports))
	mux.HandleFunc("GET "+o+"/costs/report", s.authn(s.costReport))
	mux.HandleFunc("POST "+o+"/costs/estimate", s.authn(s.estimateCost))
	mux.HandleFunc("GET "+o+"/costs/waste", s.authn(s.costWaste))
	mux.HandleFunc("GET "+o+"/costs/ai-analysis", s.authn(s.aiCostAnalysis))
	mux.HandleFunc("GET "+o+"/cost-rates", s.authn(s.listRates))
	mux.HandleFunc("PUT "+o+"/cost-rates", s.authn(s.putRate))
	mux.HandleFunc("DELETE "+o+"/cost-rates/{id}", s.authn(s.deleteRate))
	mux.HandleFunc("GET "+o+"/budgets", s.authn(s.listBudgets))
	mux.HandleFunc("POST "+o+"/budgets", s.authn(s.createBudget))
	mux.HandleFunc("GET "+o+"/budgets/{id}", s.authn(s.getBudget))
	mux.HandleFunc("PUT "+o+"/budgets/{id}", s.authn(s.updateBudget))
	mux.HandleFunc("DELETE "+o+"/budgets/{id}", s.authn(s.archiveBudget))
	mux.HandleFunc("GET "+o+"/budget-alerts", s.authn(s.listBudgetAlerts))
	mux.HandleFunc("GET "+o+"/cost-recommendations", s.authn(s.listRecommendations))
	mux.HandleFunc("POST "+o+"/cost-recommendations/refresh", s.authn(s.refreshRecommendations))
	mux.HandleFunc("POST "+o+"/cost-recommendations/{id}/decide", s.authn(s.decideRecommendation))
	mux.HandleFunc("POST "+o+"/cost-recommendations/auto-remediate", s.authn(s.autoRemediate))
	mux.HandleFunc("GET "+o+"/cost-rate-cards", s.authn(s.listRateCards))
	mux.HandleFunc("PUT "+o+"/cost-rate-cards", s.authn(s.putRateCard))
	mux.HandleFunc("GET "+o+"/cost-plans", s.authn(s.listCostPlans))
	mux.HandleFunc("POST "+o+"/cost-plans", s.authn(s.createCostPlan))
	mux.HandleFunc("GET "+o+"/cost-plans/{id}", s.authn(s.getCostPlan))
	mux.HandleFunc("POST "+o+"/cost-plans/{id}/decide", s.authn(s.decideCostPlan))
	mux.HandleFunc("GET "+o+"/cost-plans/{id}/counterfactual", s.authn(s.costPlanCounterfactual))
	mux.HandleFunc("GET "+o+"/evidence-vault", s.authn(s.getEvidenceVault))
	mux.HandleFunc("PUT "+o+"/evidence-vault", s.authn(s.putEvidenceVault))
	mux.HandleFunc("POST "+o+"/evidence-vault/backfill", s.authn(s.backfillEvidenceVault))
	mux.HandleFunc("POST "+o+"/evidence-vault/verify", s.authn(s.verifyEvidenceVault))
	mux.HandleFunc("GET "+o+"/evidence/{id}/vault", s.authn(s.getEvidenceVaultCopy))
	mux.HandleFunc("GET "+o+"/relationship-authz", s.authn(s.getRelAuthz))
	mux.HandleFunc("PUT "+o+"/relationship-authz", s.authn(s.putRelAuthz))
	mux.HandleFunc("GET "+o+"/relationship-grants", s.authn(s.listRelGrants))
	mux.HandleFunc("POST "+o+"/relationship-grants", s.authn(s.addRelGrant))
	mux.HandleFunc("DELETE "+o+"/relationship-grants/{id}", s.authn(s.removeRelGrant))
	mux.HandleFunc("GET "+o+"/relationship-check", s.authn(s.checkRelation))
	mux.HandleFunc("POST "+o+"/lineage/events", s.authn(s.ingestLineage))
	mux.HandleFunc("GET "+o+"/lineage/graph", s.authn(s.lineageGraph))
	mux.HandleFunc("GET "+o+"/lineage/datasets", s.authn(s.lineageDatasets))
	mux.HandleFunc("POST "+o+"/repository-inits/preview", s.authn(s.previewRepoInit))
	mux.HandleFunc("POST "+o+"/repository-inits", s.authn(s.createRepoInit))
	mux.HandleFunc("GET "+o+"/repository-inits", s.authn(s.listRepoInits))
	mux.HandleFunc("GET "+o+"/repository-inits/{id}", s.authn(s.getRepoInit))
	mux.HandleFunc("GET "+o+"/stack-profiles", s.authn(s.listStackProfiles))
	mux.HandleFunc("POST "+o+"/stack-recommendations", s.authn(s.recommendStack))
	mux.HandleFunc("GET "+o+"/pipelines/{id}/previews", s.authn(s.listPreviews))
	mux.HandleFunc("GET "+o+"/pipelines/{id}/preview-settings", s.authn(s.getPreviewSettings))
	mux.HandleFunc("PUT "+o+"/pipelines/{id}/preview-settings", s.authn(s.putPreviewSettings))
	mux.HandleFunc("GET "+o+"/secret-migrations", s.authn(s.listSecretMigrations))
	mux.HandleFunc("POST "+o+"/secret-migrations", s.authn(s.createSecretMigration))
	mux.HandleFunc("GET "+o+"/secret-migrations/{id}", s.authn(s.getSecretMigration))
	mux.HandleFunc("POST "+o+"/secret-migrations/{id}/run", s.authn(s.runSecretMigration))
	mux.HandleFunc("GET "+o+"/readiness-evaluations", s.authn(s.listReadiness))
	mux.HandleFunc("POST "+o+"/readiness-evaluations", s.authn(s.evaluateReadiness))
	mux.HandleFunc("GET "+o+"/readiness-evaluations/{id}", s.authn(s.getReadiness))
	mux.HandleFunc("GET "+o+"/cost-remediation-policies", s.authn(s.listRemediationPolicies))
	mux.HandleFunc("POST "+o+"/cost-remediation-policies", s.authn(s.proposeRemediationPolicy))
	mux.HandleFunc("POST "+o+"/cost-remediation-policies/{id}/decide", s.authn(s.decideRemediationPolicy))
	mux.HandleFunc("PATCH "+o+"/resources/{id}/cost", s.authn(s.setResourceCost))
	mux.HandleFunc("GET "+o+"/backup-policies", s.authn(s.listBackupPolicies))
	mux.HandleFunc("POST "+o+"/backup-policies", s.authn(s.createBackupPolicy))
	mux.HandleFunc("GET "+o+"/backup-policies/{id}", s.authn(s.getBackupPolicy))
	mux.HandleFunc("PATCH "+o+"/backup-policies/{id}", s.authn(s.updateBackupPolicy))
	mux.HandleFunc("POST "+o+"/backup-policies/{id}/run", s.authn(s.runBackupPolicy))
	mux.HandleFunc("GET "+o+"/backups", s.authn(s.listBackups))
	mux.HandleFunc("POST "+o+"/backups", s.authn(s.createBackup))
	mux.HandleFunc("GET "+o+"/backups/{id}", s.authn(s.getBackup))
	mux.HandleFunc("POST "+o+"/backups/{id}/verify", s.authn(s.verifyBackup))
	mux.HandleFunc("POST "+o+"/backups/{id}/restore", s.authn(s.restoreBackup))
	mux.HandleFunc("POST "+o+"/backups/{id}/copies", s.authn(s.copyBackup))
	mux.HandleFunc("POST "+o+"/backups/{id}/copies/{copy}/recover", s.authn(s.recoverBackupCopy))
	mux.HandleFunc("GET "+o+"/restores", s.authn(s.listRestores))
	mux.HandleFunc("GET "+o+"/restores/{id}", s.authn(s.getRestore))
	mux.HandleFunc("GET "+o+"/backup-report", s.authn(s.backupReport))
	mux.HandleFunc("GET "+o+"/backup-coverage", s.authn(s.backupCoverage))
	mux.HandleFunc("GET "+o+"/migration-modes", s.authn(s.migrationModes))
	mux.HandleFunc("GET "+o+"/audit/export", s.authn(s.exportAudit))
	mux.HandleFunc("GET "+o+"/audit/anchors", s.authn(s.listAnchors))
	mux.HandleFunc("POST "+o+"/audit/anchors", s.authn(s.createAnchor))
	mux.HandleFunc("GET "+o+"/audit/anchors/verify", s.authn(s.verifyAnchors))
	mux.HandleFunc("GET "+o+"/compliance/retention", s.authn(s.getRetentionSettings))
	mux.HandleFunc("PUT "+o+"/compliance/retention", s.authn(s.putRetentionSettings))
	mux.HandleFunc("POST "+o+"/compliance/retention/apply", s.authn(s.applyComplianceRetention))
	mux.HandleFunc("GET "+o+"/compliance/posture", s.authn(s.compliancePosture))
	mux.HandleFunc("GET "+o+"/compliance/controls", s.authn(s.complianceControls))
	mux.HandleFunc("GET "+o+"/compliance/frameworks", s.authn(s.complianceFrameworks))
	mux.HandleFunc("GET "+o+"/compliance/assessments", s.authn(s.listAssessments))
	mux.HandleFunc("POST "+o+"/compliance/assessments", s.authn(s.createAssessment))
	mux.HandleFunc("GET "+o+"/compliance/assessments/{id}", s.authn(s.getAssessment))
	mux.HandleFunc("GET "+o+"/dr/plans", s.authn(s.listDRPlans))
	mux.HandleFunc("POST "+o+"/dr/plans", s.authn(s.createDRPlan))
	mux.HandleFunc("GET "+o+"/dr/plans/{id}", s.authn(s.getDRPlan))
	mux.HandleFunc("POST "+o+"/dr/plans/{id}/drills", s.authn(s.startDRDrill))
	mux.HandleFunc("GET "+o+"/dr/drills/{id}", s.authn(s.getDRDrill))
	mux.HandleFunc("GET "+o+"/artifacts", s.authn(s.listArtifacts))
	mux.HandleFunc("POST "+o+"/artifacts", s.authn(s.createArtifact))
	mux.HandleFunc("GET "+o+"/artifacts/{id}", s.authn(s.getArtifact))
	mux.HandleFunc("POST "+o+"/artifacts/{id}/sbom", s.authn(s.uploadSBOM))
	mux.HandleFunc("GET "+o+"/artifacts/{id}/components", s.authn(s.artifactComponents))
	mux.HandleFunc("GET "+o+"/artifacts/{id}/vulnerabilities", s.authn(s.artifactVulnerabilities))
	mux.HandleFunc("GET "+o+"/artifacts/{id}/licenses", s.authn(s.artifactLicenses))
	mux.HandleFunc("POST "+o+"/artifacts/{id}/signatures", s.authn(s.signArtifact))
	mux.HandleFunc("POST "+o+"/artifacts/{id}/attestations", s.authn(s.attestArtifact))
	mux.HandleFunc("POST "+o+"/artifacts/{id}/attestations/import", s.authn(s.importAttestation))
	mux.HandleFunc("GET "+o+"/artifacts/{id}/attestations/{aid}", s.authn(s.getAttestation))
	mux.HandleFunc("GET "+o+"/artifacts/{id}/verify", s.authn(s.verifyArtifact))
	mux.HandleFunc("GET "+o+"/advisories", s.authn(s.listAdvisories))
	mux.HandleFunc("POST "+o+"/advisories/import", s.authn(s.importAdvisories))
	mux.HandleFunc("GET "+o+"/vulnerability-exceptions", s.authn(s.listVulnExceptions))
	mux.HandleFunc("POST "+o+"/vulnerability-exceptions", s.authn(s.createVulnException))
	mux.HandleFunc("GET "+o+"/supply-chain/policy", s.authn(s.getSupplyChainPolicy))
	mux.HandleFunc("PUT "+o+"/supply-chain/policy", s.authn(s.putSupplyChainPolicy))
	mux.HandleFunc("GET "+o+"/supply-chain/where-used", s.authn(s.whereUsed))
	mux.HandleFunc("GET "+o+"/pipelines", s.authn(s.listPipelines))
	mux.HandleFunc("POST "+o+"/pipelines", s.authn(s.createPipeline))
	mux.HandleFunc("GET "+o+"/pipelines/{id}", s.authn(s.getPipeline))
	mux.HandleFunc("GET "+o+"/pipelines/{id}/history", s.authn(s.pipelineHistory))
	mux.HandleFunc("GET "+o+"/pipelines/{id}/runs", s.authn(s.listPipelineRuns))
	mux.HandleFunc("POST "+o+"/pipelines/{id}/runs", s.authn(s.recordPipelineRun))
	mux.HandleFunc("GET "+o+"/pipeline-runs/{id}", s.authn(s.getPipelineRun))
	mux.HandleFunc("POST "+o+"/pipeline-runs/{id}/artifacts", s.authn(s.linkRunArtifact))
	mux.HandleFunc("POST "+o+"/pipeline-runs/{id}/test-reports", s.authn(s.addTestReport))
	mux.HandleFunc("POST "+o+"/pipeline-templates", s.authn(s.pipelineTemplate))
	mux.HandleFunc("GET "+o+"/releases", s.authn(s.listReleases))
	mux.HandleFunc("POST "+o+"/releases", s.authn(s.createRelease))
	mux.HandleFunc("GET "+o+"/releases/{id}", s.authn(s.getRelease))
	mux.HandleFunc("POST "+o+"/releases/{id}/approve", s.authn(s.approveRelease))
	mux.HandleFunc("GET "+o+"/ops/services/{id}/promotion-path", s.authn(s.getPromotionPath))
	mux.HandleFunc("PUT "+o+"/ops/services/{id}/promotion-path", s.authn(s.putPromotionPath))
	mux.HandleFunc("GET "+o+"/ops/services/{id}/stage-targets", s.authn(s.listStageTargets))
	mux.HandleFunc("PUT "+o+"/ops/services/{id}/stage-targets/{stage}", s.authn(s.putStageTarget))
	mux.HandleFunc("DELETE "+o+"/ops/services/{id}/stage-targets/{stage}", s.authn(s.deleteStageTarget))
	mux.HandleFunc("GET "+o+"/ops/services/{id}/delivery", s.authn(s.productDelivery))
	mux.HandleFunc("POST "+o+"/ops/services/{id}/operations-kit", s.authn(s.applyOpsKit))
	mux.HandleFunc("GET "+o+"/product-ideas", s.authn(s.listIdeas))
	mux.HandleFunc("POST "+o+"/product-ideas", s.authn(s.createIdea))
	mux.HandleFunc("GET "+o+"/product-ideas/{id}", s.authn(s.getIdea))
	mux.HandleFunc("GET "+o+"/product-ideas/{id}/questions", s.authn(s.ideaQuestions))
	mux.HandleFunc("POST "+o+"/product-ideas/{id}/answers", s.authn(s.answerIdea))
	mux.HandleFunc("GET "+o+"/product-ideas/{id}/requirements", s.authn(s.ideaRequirements))
	mux.HandleFunc("POST "+o+"/product-ideas/{id}/requirements", s.authn(s.addIdeaRequirement))
	mux.HandleFunc("GET "+o+"/product-ideas/{id}/specs", s.authn(s.listIdeaSpecs))
	mux.HandleFunc("POST "+o+"/product-ideas/{id}/specs", s.authn(s.createIdeaSpec))
	mux.HandleFunc("POST "+o+"/product-ideas/{id}/specs/{sid}/approve", s.authn(s.approveIdeaSpec))
	mux.HandleFunc("GET "+o+"/product-ideas/{id}/architecture-proposals", s.authn(s.ideaProposals))
	mux.HandleFunc("POST "+o+"/product-ideas/{id}/architecture-proposals/{key}/accept", s.authn(s.acceptIdeaProposal))
	mux.HandleFunc("POST "+o+"/product-ideas/{id}/environments", s.authn(s.provisionIdeaEnvironment))
	mux.HandleFunc("POST "+o+"/product-ideas/{id}/workspaces", s.authn(s.provisionIdeaWorkspace))
	mux.HandleFunc("GET "+o+"/product-ideas/{id}/data-models", s.authn(s.listIdeaData))
	mux.HandleFunc("POST "+o+"/product-ideas/{id}/data-models", s.authn(s.setupIdeaData))
	mux.HandleFunc("GET "+o+"/product-ideas/{id}/data-models/{mid}", s.authn(s.getIdeaData))
	mux.HandleFunc("GET "+o+"/product-ideas/{id}/data-models/{mid}/openapi", s.authn(s.getIdeaDataOpenAPI))
	mux.HandleFunc("GET "+o+"/ops/services/{id}/scaling-guidance", s.authn(s.scalingGuidance))
	mux.HandleFunc("GET "+o+"/datasets", s.authn(s.listDatasets))
	mux.HandleFunc("GET "+o+"/work/imports", s.authn(s.listWorkImports))
	mux.HandleFunc("GET "+o+"/self-service/actions", s.authn(s.listSelfServiceActions))
	mux.HandleFunc("GET "+o+"/self-service/actions/{name}", s.authn(s.getSelfServiceAction))
	mux.HandleFunc("PUT "+o+"/self-service/actions/{name}", s.authn(s.putSelfServiceAction))
	mux.HandleFunc("POST "+o+"/self-service/actions/{name}/runs", s.authn(s.runSelfServiceAction))
	mux.HandleFunc("GET "+o+"/self-service/runs", s.authn(s.listSelfServiceRuns))
	mux.HandleFunc("GET "+o+"/self-service/runs/{id}", s.authn(s.getSelfServiceRun))
	mux.HandleFunc("POST "+o+"/self-service/runs/{id}/decision", s.authn(s.decideSelfServiceRun))
	mux.HandleFunc("POST "+o+"/work/imports", s.authn(s.startWorkImport))
	mux.HandleFunc("GET "+o+"/work/imports/{id}", s.authn(s.getWorkImport))
	mux.HandleFunc("POST "+o+"/datasets", s.authn(s.createDataset))
	mux.HandleFunc("GET "+o+"/datasets/{id}", s.authn(s.getDataset))
	mux.HandleFunc("POST "+o+"/datasets/{id}/versions", s.authn(s.snapshotDataset))
	mux.HandleFunc("GET "+o+"/datasets/{id}/compare", s.authn(s.compareDatasetVersions))
	mux.HandleFunc("GET "+o+"/ops/services/{id}/context", s.authn(s.serviceContext))
	mux.HandleFunc("GET "+o+"/deployments", s.authn(s.listDeployments))
	mux.HandleFunc("POST "+o+"/deployments", s.authn(s.createDeployment))
	mux.HandleFunc("GET "+o+"/deployments/gates", s.authn(s.previewGates))
	mux.HandleFunc("GET "+o+"/deployments/{id}", s.authn(s.getDeployment))
	mux.HandleFunc("POST "+o+"/deployments/{id}/advance", s.authn(s.advanceDeployment))
	mux.HandleFunc("POST "+o+"/deployments/{id}/rollback", s.authn(s.rollbackDeployment))
	mux.HandleFunc("POST "+o+"/deployments/{id}/verifications", s.authn(s.verifyDeployment))
	mux.HandleFunc("GET "+o+"/deployments/{id}/verifications", s.authn(s.listVerifications))
	mux.HandleFunc("GET "+o+"/deployments/{id}/verifications/{vid}", s.authn(s.getVerification))
	mux.HandleFunc("GET "+o+"/lineage", s.authn(s.lineage))
	mux.HandleFunc("GET "+o+"/artifacts/{id}/reproducibility", s.authn(s.artifactReproducibility))
	mux.HandleFunc("POST /api/v1/hooks/pipelines/{id}/{provider}", s.pipelineWebhook)
	mux.HandleFunc("POST /api/v1/hooks/work/{id}", s.workInbound)
	mux.HandleFunc("POST /api/v1/hooks/extensions/{id}", s.extensionWebhook)
	mux.HandleFunc("POST "+o+"/quality/scans", s.authn(s.uploadQualityScan))
	mux.HandleFunc("GET "+o+"/quality/scans", s.authn(s.listQualityScans))
	mux.HandleFunc("GET "+o+"/quality/scans/{id}", s.authn(s.getQualityScan))
	mux.HandleFunc("GET "+o+"/quality/findings", s.authn(s.listQualityFindings))
	mux.HandleFunc("GET "+o+"/quality/suppressions", s.authn(s.listQualitySuppressions))
	mux.HandleFunc("POST "+o+"/quality/suppressions", s.authn(s.createQualitySuppression))
	mux.HandleFunc("DELETE "+o+"/quality/suppressions/{id}", s.authn(s.revokeQualitySuppression))
	mux.HandleFunc("POST "+o+"/quality/coverage", s.authn(s.uploadCoverage))
	mux.HandleFunc("GET "+o+"/quality/coverage", s.authn(s.coverageTrend))
	mux.HandleFunc("POST "+o+"/quality/load-tests", s.authn(s.uploadLoadTest))
	mux.HandleFunc("GET "+o+"/quality/load-tests", s.authn(s.listLoadTests))
	mux.HandleFunc("POST "+o+"/quality/profiles", s.authn(s.uploadProfile))
	mux.HandleFunc("GET "+o+"/quality/profiles", s.authn(s.listProfiles))
	mux.HandleFunc("GET "+o+"/quality/profiles/{id}", s.authn(s.getProfile))
	mux.HandleFunc("POST "+o+"/quality/contracts", s.authn(s.uploadContract))
	mux.HandleFunc("GET "+o+"/quality/contracts", s.authn(s.listContracts))
	mux.HandleFunc("GET "+o+"/quality/contracts/{id}", s.authn(s.getContract))
	mux.HandleFunc("GET "+o+"/quality/gate", s.authn(s.getQualityGate))
	mux.HandleFunc("PUT "+o+"/quality/gate", s.authn(s.putQualityGate))
	mux.HandleFunc("GET "+o+"/quality/evaluate", s.authn(s.evaluateQuality))
	mux.HandleFunc("GET "+o+"/remote/gateways", s.authn(s.listGateways))
	mux.HandleFunc("POST "+o+"/remote/gateways", s.authn(s.createGateway))
	mux.HandleFunc("GET "+o+"/remote/targets", s.authn(s.listRemoteTargets))
	mux.HandleFunc("POST "+o+"/remote/targets", s.authn(s.createRemoteTarget))
	mux.HandleFunc("GET "+o+"/remote/targets/{id}", s.authn(s.getRemoteTarget))
	mux.HandleFunc("DELETE "+o+"/remote/targets/{id}", s.authn(s.deleteRemoteTarget))
	mux.HandleFunc("GET "+o+"/remote/access-requests", s.authn(s.listAccessRequests))
	mux.HandleFunc("POST "+o+"/remote/access-requests", s.authn(s.requestAccess))
	mux.HandleFunc("POST "+o+"/remote/access-requests/{id}/approve", s.authn(s.approveAccess))
	mux.HandleFunc("POST "+o+"/remote/access-requests/{id}/deny", s.authn(s.denyAccess))
	mux.HandleFunc("POST "+o+"/remote/access-requests/{id}/revoke", s.authn(s.revokeAccess))
	mux.HandleFunc("GET "+o+"/remote/sessions", s.authn(s.listRemoteSessions))
	mux.HandleFunc("POST "+o+"/remote/sessions", s.authn(s.startRemoteSession))
	mux.HandleFunc("GET "+o+"/remote/sessions/{id}", s.authn(s.getRemoteSession))
	mux.HandleFunc("POST "+o+"/remote/sessions/{id}/close", s.authn(s.closeRemoteSession))
	mux.HandleFunc("POST "+o+"/remote/sessions/{id}/revoke", s.authn(s.revokeRemoteSession))
	mux.HandleFunc("GET "+o+"/remote/ssh-ca", s.authn(s.sshCA))
	mux.HandleFunc("GET "+o+"/remote/ssh-ca/revoked-keys", s.authn(s.sshRevokedKeys))
	mux.HandleFunc("GET "+o+"/sso", s.authn(s.getSSO))
	mux.HandleFunc("PUT "+o+"/sso", s.authn(s.putSSO))
	mux.HandleFunc("GET "+o+"/scim-tokens", s.authn(s.listScimTokens))
	mux.HandleFunc("POST "+o+"/scim-tokens", s.authn(s.createScimToken))
	mux.HandleFunc("DELETE "+o+"/scim-tokens/{id}", s.authn(s.revokeScimToken))
	mux.HandleFunc("GET /api/v1/auth/oidc/{org}/start", s.oidcStart)
	mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.oidcCallback)
	mux.HandleFunc("POST /api/v1/auth/oidc/exchange", s.oidcExchange)
	mux.HandleFunc("GET "+o+"/sso/saml", s.authn(s.getSAML))
	mux.HandleFunc("PUT "+o+"/sso/saml", s.authn(s.putSAML))
	mux.HandleFunc("DELETE "+o+"/sso/saml", s.authn(s.deleteSAML))
	mux.HandleFunc("GET /api/v1/auth/saml/{org}/metadata", s.samlMetadata)
	mux.HandleFunc("GET /api/v1/auth/saml/{org}/start", s.samlStart)
	mux.HandleFunc("POST /api/v1/auth/saml/{org}/acs", s.samlACS)
	mux.HandleFunc("POST /api/v1/auth/ldap/{org}/login", s.ldapLogin)
	mux.HandleFunc("GET "+o+"/ldap", s.authn(s.getLDAP))
	mux.HandleFunc("PUT "+o+"/ldap", s.authn(s.putLDAP))
	mux.HandleFunc("POST "+o+"/ldap/test", s.authn(s.testLDAP))
	mux.HandleFunc("POST "+o+"/ldap/migrate", s.authn(s.migrateDirectory))
	s.scimRoutes(mux)
	mux.HandleFunc("GET "+o+"/metrics/sources", s.authn(s.listMetricSources))
	mux.HandleFunc("POST "+o+"/metrics/sources", s.authn(s.createMetricSource))
	mux.HandleFunc("POST "+o+"/metrics/sources/{id}/pull", s.authn(s.pullMetricSource))
	mux.HandleFunc("GET "+o+"/metrics/series", s.authn(s.listMetricSeries))
	mux.HandleFunc("POST "+o+"/metrics/series", s.authn(s.createMetricSeries))
	mux.HandleFunc("GET "+o+"/metrics/series/{id}", s.authn(s.getMetricSeries))
	mux.HandleFunc("POST "+o+"/metrics/series/{id}/samples", s.authn(s.pushMetricSamples))
	mux.HandleFunc("GET "+o+"/metrics/series/{id}/samples", s.authn(s.metricSamples))
	mux.HandleFunc("GET "+o+"/metrics/series/{id}/regression", s.authn(s.metricRegression))
	mux.HandleFunc("GET "+o+"/capacity", s.authn(s.listCapacity))
	mux.HandleFunc("POST "+o+"/capacity", s.authn(s.createCapacity))
	mux.HandleFunc("GET "+o+"/capacity/rightsizing", s.authn(s.capacityRightsizing))
	mux.HandleFunc("GET "+o+"/capacity/{id}", s.authn(s.getCapacity))
	mux.HandleFunc("GET "+o+"/forecasts/cost", s.authn(s.costForecast))
	mux.HandleFunc("GET "+o+"/forecasts/deployment-risk", s.authn(s.deploymentRisk))
	mux.HandleFunc("GET "+o+"/forecasts/calibration", s.authn(s.forecastCalibration))
	mux.HandleFunc("POST "+o+"/forecasts/evaluate", s.authn(s.evaluateForecasts))
	mux.HandleFunc("GET "+o+"/decisions", s.authn(s.listDecisions))
	mux.HandleFunc("POST "+o+"/decisions", s.authn(s.createDecision))
	mux.HandleFunc("GET "+o+"/decisions/{id}", s.authn(s.getDecision))
	mux.HandleFunc("PATCH "+o+"/decisions/{id}", s.authn(s.updateDecision))
	mux.HandleFunc("POST "+o+"/decisions/{id}/supersede", s.authn(s.supersedeDecision))
	mux.HandleFunc("GET "+o+"/lessons", s.authn(s.listLessons))
	mux.HandleFunc("POST "+o+"/lessons", s.authn(s.createLesson))
	mux.HandleFunc("POST "+o+"/lessons/import-postmortems", s.authn(s.importPostmortemLessons))
	mux.HandleFunc("POST "+o+"/memory/links", s.authn(s.createMemoryLink))
	mux.HandleFunc("DELETE "+o+"/memory/links/{id}", s.authn(s.deleteMemoryLink))
	mux.HandleFunc("GET "+o+"/memory/graph", s.authn(s.memoryGraph))
	mux.HandleFunc("GET "+o+"/timeline", s.authn(s.timeline))
	mux.HandleFunc("GET "+o+"/entities/{id}/compare", s.authn(s.compareEntity))
	mux.HandleFunc("GET "+o+"/incidents/{id}/reconstruction", s.authn(s.reconstructIncident))
	mux.HandleFunc("GET "+o+"/search", s.authn(s.search))
	mux.HandleFunc("POST "+o+"/evolution/detect", s.authn(s.runDetectors))
	mux.HandleFunc("GET "+o+"/evolution/findings", s.authn(s.listFindings))
	mux.HandleFunc("PATCH "+o+"/evolution/findings/{id}", s.authn(s.updateFinding))
	mux.HandleFunc("GET "+o+"/environments/{id}/guardrails", s.authn(s.getEnvironmentGuardrails))
	mux.HandleFunc("PUT "+o+"/environments/{id}/guardrails/budget", s.authn(s.setEnvironmentBudget))
	mux.HandleFunc("PUT "+o+"/environments/{id}/guardrails/network", s.authn(s.setEnvironmentNetwork))
	mux.HandleFunc("DELETE "+o+"/environments/{id}/guardrails/network", s.authn(s.removeEnvironmentNetwork))
	mux.HandleFunc("POST "+o+"/environments/{id}/guardrails/identity", s.authn(s.createEnvironmentIdentity))
	mux.HandleFunc("DELETE "+o+"/environments/{id}/guardrails/identity", s.authn(s.revokeEnvironmentIdentity))
	mux.HandleFunc("GET "+o+"/ci-migrations", s.authn(s.listCIMigrations))
	mux.HandleFunc("POST "+o+"/ci-migrations", s.authn(s.startCIMigration))
	mux.HandleFunc("GET "+o+"/ci-migrations/{id}", s.authn(s.getCIMigration))
	mux.HandleFunc("GET "+o+"/dns-migrations", s.authn(s.listDNSMigrations))
	mux.HandleFunc("POST "+o+"/dns-migrations", s.authn(s.startDNSMigration))
	mux.HandleFunc("GET "+o+"/dns-migrations/{id}", s.authn(s.getDNSMigration))
	mux.HandleFunc("GET "+o+"/coexistence", s.authn(s.listCoexistence))
	mux.HandleFunc("POST "+o+"/coexistence", s.authn(s.createCoexistence))
	mux.HandleFunc("GET "+o+"/coexistence/{id}", s.authn(s.getCoexistence))
	mux.HandleFunc("POST "+o+"/coexistence/{id}/assess", s.authn(s.reassessCoexistence))
	mux.HandleFunc("POST "+o+"/coexistence/{id}/start", s.authn(s.startCoexistence))
	mux.HandleFunc("POST "+o+"/coexistence/{id}/refresh", s.authn(s.refreshCoexistence))
	mux.HandleFunc("POST "+o+"/coexistence/{id}/cutover", s.authn(s.cutoverCoexistence))
	mux.HandleFunc("POST "+o+"/coexistence/{id}/rollback", s.authn(s.rollbackCoexistence))
	mux.HandleFunc("POST "+o+"/intents/parse", s.authn(s.parseIntent))
	mux.HandleFunc("GET "+o+"/intents", s.authn(s.listIntents))
	mux.HandleFunc("POST "+o+"/intents", s.authn(s.createIntent))
	mux.HandleFunc("GET "+o+"/intents/{id}", s.authn(s.getIntent))
	mux.HandleFunc("POST "+o+"/intents/{id}/execute", s.authn(s.executeIntent))
	mux.HandleFunc("GET "+o+"/artifact-repositories", s.authn(s.listArtifactRepos))
	mux.HandleFunc("POST "+o+"/artifact-repositories", s.authn(s.createArtifactRepo))
	mux.HandleFunc("GET "+o+"/artifact-repositories/{id}", s.authn(s.getArtifactRepo))
	mux.HandleFunc("POST "+o+"/artifact-repositories/{id}/import", s.authn(s.importArtifactRepoTag))
	mux.HandleFunc("GET "+o+"/artifact-repositories/{id}/retention", s.authn(s.planArtifactRetention))
	mux.HandleFunc("POST "+o+"/artifact-repositories/{id}/retention", s.authn(s.applyArtifactRetention))
	mux.HandleFunc("POST "+o+"/provider-replacements", s.authn(s.createReplacement))
	mux.HandleFunc("GET "+o+"/provider-replacements", s.authn(s.listReplacements))
	mux.HandleFunc("GET "+o+"/provider-replacements/{id}", s.authn(s.getReplacement))
	mux.HandleFunc("POST "+o+"/provider-replacements/{id}/approve", s.authn(s.approveReplacement))
	mux.HandleFunc("POST "+o+"/provider-replacements/{id}/apply", s.authn(s.applyReplacement))
	mux.HandleFunc("POST "+o+"/provider-replacements/{id}/rollback", s.authn(s.rollbackReplacement))
	mux.HandleFunc("GET "+o+"/evolution/paths", s.authn(s.listEvolutionPaths))
	mux.HandleFunc("POST "+o+"/evolution/paths", s.authn(s.createEvolutionPath))
	mux.HandleFunc("GET "+o+"/evolution/paths/{id}", s.authn(s.getEvolutionPath))
	mux.HandleFunc("POST "+o+"/evolution/paths/{id}/start", s.authn(s.startEvolutionPath))
	mux.HandleFunc("POST "+o+"/evolution/paths/{id}/attest", s.authn(s.attestEvolutionCriterion))
	mux.HandleFunc("POST "+o+"/evolution/paths/{id}/advance", s.authn(s.advanceEvolutionPath))
	mux.HandleFunc("POST "+o+"/evolution/paths/{id}/rollback", s.authn(s.rollbackEvolutionStage))
	mux.HandleFunc("POST "+o+"/evolution/paths/{id}/decision", s.authn(s.decideDecommission))
	mux.HandleFunc("POST "+o+"/evolution/paths/{id}/abandon", s.authn(s.abandonEvolutionPath))
	mux.HandleFunc("GET "+o+"/unknowns", s.authn(s.listUnknowns))
	mux.HandleFunc("POST "+o+"/unknowns", s.authn(s.addUnknown))
	mux.HandleFunc("POST "+o+"/unknowns/{id}/status", s.authn(s.setUnknownStatus))
	mux.HandleFunc("GET "+o+"/integrations/health", s.authn(s.integrationHealth))
	mux.HandleFunc("GET "+o+"/work/settings", s.authn(s.getPMSettings))
	mux.HandleFunc("PUT "+o+"/work/settings", s.authn(s.setPMSettings))
	mux.HandleFunc("GET "+o+"/work/items", s.authn(s.listItems))
	mux.HandleFunc("POST "+o+"/work/items", s.authn(s.createItem))
	mux.HandleFunc("GET "+o+"/work/items/{key}", s.authn(s.getItem))
	mux.HandleFunc("PATCH "+o+"/work/items/{key}", s.authn(s.updateItem))
	mux.HandleFunc("POST "+o+"/work/items/{key}/move", s.authn(s.moveItem))
	mux.HandleFunc("PUT "+o+"/work/items/{key}/dependencies/{dep}", s.authn(s.addItemDependency))
	mux.HandleFunc("DELETE "+o+"/work/items/{key}/dependencies/{dep}", s.authn(s.removeItemDependency))
	mux.HandleFunc("GET "+o+"/work/items/{key}/comments", s.authn(s.listComments))
	mux.HandleFunc("POST "+o+"/work/items/{key}/comments", s.authn(s.addComment))
	mux.HandleFunc("PATCH "+o+"/work/comments/{id}", s.authn(s.editComment))
	mux.HandleFunc("GET "+o+"/work/items/{key}/activity", s.authn(s.itemActivity))
	mux.HandleFunc("GET "+o+"/work/items/{key}/approvals", s.authn(s.listItemApprovals))
	mux.HandleFunc("POST "+o+"/work/items/{key}/approvals", s.authn(s.requestItemApproval))
	mux.HandleFunc("GET "+o+"/work/approvals", s.authn(s.myApprovals))
	mux.HandleFunc("POST "+o+"/work/approvals/{id}/decision", s.authn(s.decideItemApproval))
	mux.HandleFunc("GET "+o+"/work/items/{key}/attachments", s.authn(s.listAttachments))
	mux.HandleFunc("POST "+o+"/work/items/{key}/attachments", s.authn(s.uploadAttachment))
	mux.HandleFunc("GET "+o+"/work/attachments/{id}", s.authn(s.downloadAttachment))
	mux.HandleFunc("POST "+o+"/work/items/{key}/links", s.authn(s.addItemLink))
	mux.HandleFunc("GET "+o+"/work/items/{key}/trace", s.authn(s.traceItem))
	mux.HandleFunc("GET "+o+"/work/board", s.authn(s.workBoard))
	mux.HandleFunc("GET "+o+"/work/roadmap", s.authn(s.workRoadmap))
	mux.HandleFunc("GET "+o+"/work/gantt", s.authn(s.workGantt))
	mux.HandleFunc("GET "+o+"/work/velocity", s.authn(s.workVelocity))
	mux.HandleFunc("GET "+o+"/work/decisions", s.authn(s.listWorkDecisions))
	mux.HandleFunc("GET "+o+"/work/milestones", s.authn(s.listMilestones))
	mux.HandleFunc("POST "+o+"/work/milestones", s.authn(s.createMilestone))
	mux.HandleFunc("GET "+o+"/work/sprints", s.authn(s.listSprints))
	mux.HandleFunc("POST "+o+"/work/sprints", s.authn(s.createSprint))
	mux.HandleFunc("POST "+o+"/work/sprints/{id}/start", s.authn(s.startSprint))
	mux.HandleFunc("POST "+o+"/work/sprints/{id}/close", s.authn(s.closeSprint))
	mux.HandleFunc("GET "+o+"/work/connectors", s.authn(s.listConnectors))
	mux.HandleFunc("POST "+o+"/work/connectors", s.authn(s.createConnector))
	mux.HandleFunc("GET "+o+"/work/connectors/{id}/deliveries", s.authn(s.connectorDeliveries))
	mux.HandleFunc("POST "+o+"/work/connectors/{id}/enable", s.authn(s.connectorAction("enable")))
	mux.HandleFunc("POST "+o+"/work/connectors/{id}/disable", s.authn(s.connectorAction("disable")))
	mux.HandleFunc("POST "+o+"/work/connectors/{id}/retry", s.authn(s.connectorAction("retry")))
	mux.HandleFunc("GET "+o+"/knowledge", s.authn(s.listDocs))
	mux.HandleFunc("POST "+o+"/knowledge", s.authn(s.createDoc))
	mux.HandleFunc("GET "+o+"/knowledge/{slug}", s.authn(s.getDoc))
	mux.HandleFunc("PATCH "+o+"/knowledge/{slug}", s.authn(s.updateDoc))
	mux.HandleFunc("GET "+o+"/knowledge/{slug}/versions", s.authn(s.docVersions))
	mux.HandleFunc("GET "+o+"/knowledge-export/mkdocs", s.authn(s.exportMkDocs))
	mux.HandleFunc("POST "+o+"/knowledge-import", s.authn(s.importDocs))
	mux.HandleFunc("GET "+o+"/extensions/registry", s.authn(s.searchExtensions))
	mux.HandleFunc("GET "+o+"/extensions/discovered", s.authn(s.discoveredExtensions))
	mux.HandleFunc("GET "+o+"/extensions/registry/{ns}/{name}", s.authn(s.getExtension))
	mux.HandleFunc("GET "+o+"/extensions/registry/{ns}/{name}/versions/{version}", s.authn(s.getExtensionVersion))
	mux.HandleFunc("GET "+o+"/extensions/registry/{ns}/{name}/versions/{version}/trust", s.authn(s.extensionTrust))
	mux.HandleFunc("POST "+o+"/extensions/registry/{ns}/{name}/versions/{version}/yank", s.authn(s.yankExtension))
	mux.HandleFunc("POST "+o+"/extensions/registry/{ns}/{name}/versions/{version}/revoke", s.authn(s.revokeExtension))
	mux.HandleFunc("POST "+o+"/extensions/publish", s.authn(s.publishExtension))
	mux.HandleFunc("GET "+o+"/extensions/namespaces", s.authn(s.listExtNamespaces))
	mux.HandleFunc("POST "+o+"/extensions/namespaces", s.authn(s.claimExtNamespace))
	mux.HandleFunc("GET "+o+"/extensions/namespaces/{name}", s.authn(s.getExtNamespace))
	mux.HandleFunc("POST "+o+"/extensions/namespaces/{name}/keys", s.authn(s.addExtKey))
	mux.HandleFunc("POST "+o+"/extensions/namespaces/{name}/verify", s.authn(s.verifyExtNamespace))
	mux.HandleFunc("POST "+o+"/extensions/keys/{id}/revoke", s.authn(s.revokeExtensionKey))
	mux.HandleFunc("GET "+o+"/extensions/installs", s.authn(s.listExtInstalls))
	mux.HandleFunc("POST "+o+"/extensions/installs", s.authn(s.installExtension))
	mux.HandleFunc("GET "+o+"/extensions/installs/{id}", s.authn(s.getExtInstall))
	mux.HandleFunc("DELETE "+o+"/extensions/installs/{id}", s.authn(s.uninstallExtension))
	mux.HandleFunc("POST "+o+"/extensions/installs/{id}/upgrade", s.authn(s.upgradeExtension))
	mux.HandleFunc("POST "+o+"/extensions/installs/{id}/promote", s.authn(s.promoteExtension))
	mux.HandleFunc("POST "+o+"/extensions/installs/{id}/rollback", s.authn(s.rollbackExtension))
	mux.HandleFunc("POST "+o+"/extensions/installs/{id}/enable", s.authn(s.setExtStatus(true)))
	mux.HandleFunc("POST "+o+"/extensions/installs/{id}/disable", s.authn(s.setExtStatus(false)))
	mux.HandleFunc("PUT "+o+"/extensions/installs/{id}/config", s.authn(s.configureExtension))
	mux.HandleFunc("POST "+o+"/extensions/installs/{id}/invoke", s.authn(s.invokeExtension))
	mux.HandleFunc("GET "+o+"/extensions/installs/{id}/invocations", s.authn(s.listExtInvocations))
	mux.HandleFunc("GET "+o+"/extensions/invocations/{id}", s.authn(s.getExtInvocation))
	mux.HandleFunc("GET "+o+"/extensions/ui", s.authn(s.listExtensionUI))
	mux.HandleFunc("POST "+o+"/extensions/installs/{id}/ui/{page}/submit", s.authn(s.submitExtensionUI))
	mux.HandleFunc("POST "+o+"/ai/chat", s.authn(s.aiChat))
	mux.HandleFunc("POST "+o+"/ai/scan", s.authn(s.aiScan))
	mux.HandleFunc("GET "+o+"/ai/requests", s.authn(s.listAIRequests))
	mux.HandleFunc("GET "+o+"/ai/requests/{id}", s.authn(s.getAIRequest))
	mux.HandleFunc("GET "+o+"/ai/usage", s.authn(s.aiUsage))
	mux.HandleFunc("GET "+o+"/ai/monitoring", s.authn(s.aiMonitoring))
	mux.HandleFunc("GET "+o+"/ai/eval-suites", s.authn(s.listEvalSuites))
	mux.HandleFunc("POST "+o+"/ai/eval-suites", s.authn(s.createEvalSuite))
	mux.HandleFunc("GET "+o+"/ai/eval-suites/{id}", s.authn(s.getEvalSuite))
	mux.HandleFunc("GET "+o+"/ai/evals", s.authn(s.listEvalRuns))
	mux.HandleFunc("POST "+o+"/ai/evals", s.authn(s.startEvalRun))
	mux.HandleFunc("GET "+o+"/ai/evals/{id}", s.authn(s.getEvalRun))
	mux.HandleFunc("GET "+o+"/ai/endpoints", s.authn(s.listAIEndpoints))
	mux.HandleFunc("POST "+o+"/ai/endpoints", s.authn(s.createAIEndpoint))
	mux.HandleFunc("POST "+o+"/ai/endpoints/from-workload", s.authn(s.createHostedAIEndpoint))
	mux.HandleFunc("POST "+o+"/ai/endpoints/{id}/enable", s.authn(s.setAIEndpoint(true)))
	mux.HandleFunc("POST "+o+"/ai/endpoints/{id}/disable", s.authn(s.setAIEndpoint(false)))
	mux.HandleFunc("POST "+o+"/ai/endpoints/{id}/check", s.authn(s.checkAIEndpoint))
	mux.HandleFunc("GET "+o+"/ai/models", s.authn(s.listAIModels))
	mux.HandleFunc("POST "+o+"/ai/models", s.authn(s.createAIModel))
	mux.HandleFunc("POST "+o+"/ai/models/{id}/deprecate", s.authn(s.deprecateAIModel))
	mux.HandleFunc("GET "+o+"/ai/aliases", s.authn(s.listAIAliases))
	mux.HandleFunc("GET "+o+"/ai/aliases/{alias}", s.authn(s.getAIAlias))
	mux.HandleFunc("PUT "+o+"/ai/aliases/{alias}", s.authn(s.putAIAlias))
	mux.HandleFunc("POST "+o+"/ai/aliases/{alias}/rollback", s.authn(s.rollbackAIAlias))
	mux.HandleFunc("GET "+o+"/ai/policy", s.authn(s.getAIPolicy))
	mux.HandleFunc("PUT "+o+"/ai/policy", s.authn(s.putAIPolicy))
	mux.HandleFunc("PUT "+o+"/ai/kill-switch", s.authn(s.aiKillSwitch))
	mux.HandleFunc("GET "+o+"/ai/agents", s.authn(s.listAIAgents))
	mux.HandleFunc("GET "+o+"/ai/agent-templates", s.authn(s.listAgentTemplates))
	mux.HandleFunc("POST "+o+"/ai/agents", s.authn(s.createAIAgent))
	mux.HandleFunc("GET "+o+"/ai/agents/{id}", s.authn(s.getAIAgent))
	mux.HandleFunc("POST "+o+"/ai/agents/{id}/revoke", s.authn(s.revokeAIAgent))
	mux.HandleFunc("POST "+o+"/ai/agents/{id}/tokens", s.authn(s.issueAIAgentToken))
	mux.HandleFunc("GET "+o+"/ai/agent-sandbox", s.authn(s.getAgentSandbox))
	mux.HandleFunc("PUT "+o+"/ai/agent-sandbox", s.authn(s.putAgentSandbox))
	mux.HandleFunc("GET "+o+"/ai/agents/{id}/runs", s.authn(s.listAgentRuns))
	mux.HandleFunc("POST "+o+"/ai/agents/{id}/runs", s.authn(s.startAgentRun))
	mux.HandleFunc("GET "+o+"/ai/agent-runs/{id}", s.authn(s.getAgentRun))
	mux.HandleFunc("GET "+o+"/ai/agent-workflows", s.authn(s.listAgentWorkflows))
	mux.HandleFunc("POST "+o+"/ai/agent-workflows", s.authn(s.startAgentWorkflow))
	mux.HandleFunc("GET "+o+"/ai/agent-workflows/{id}", s.authn(s.getAgentWorkflow))
	mux.HandleFunc("POST "+o+"/ai/agent-workflows/{id}/decide", s.authn(s.decideAgentWorkflow))
	mux.HandleFunc("POST "+o+"/ai/agent-workflows/{id}/cancel", s.authn(s.cancelAgentWorkflow))
	mux.HandleFunc("GET "+o+"/ai/tools", s.authn(s.listAITools))
	mux.HandleFunc("POST "+o+"/ai/tools", s.authn(s.createAITool))
	mux.HandleFunc("GET "+o+"/ai/tool-calls", s.authn(s.listAIToolCalls))
	mux.HandleFunc("POST "+o+"/ai/tool-calls", s.authn(s.requestAIToolCall))
	mux.HandleFunc("GET "+o+"/ai/tool-calls/{id}", s.authn(s.getAIToolCall))
	mux.HandleFunc("POST "+o+"/ai/tool-calls/{id}/approve", s.authn(s.decideAIToolCall(true)))
	mux.HandleFunc("POST "+o+"/ai/tool-calls/{id}/reject", s.authn(s.decideAIToolCall(false)))
	mux.HandleFunc("POST "+o+"/ai/tool-calls/{id}/result", s.authn(s.reportAIToolResult))
	mux.HandleFunc("GET "+o+"/transfers", s.authn(s.listTransfers))
	mux.HandleFunc("POST "+o+"/transfers", s.authn(s.startTransfer))
	mux.HandleFunc("GET "+o+"/transfers/{id}", s.authn(s.getTransfer))
	mux.HandleFunc("POST "+o+"/transfers/{id}/cancel", s.authn(s.cancelTransfer))
	mux.HandleFunc("GET "+o+"/transfer-settings", s.authn(s.getTransferSettings))
	mux.HandleFunc("PUT "+o+"/transfer-settings", s.authn(s.putTransferSettings))
	mux.HandleFunc("GET "+o+"/correlations", s.authn(s.listCorrelations))
	mux.HandleFunc("POST "+o+"/correlations", s.authn(s.startCorrelation))
	mux.HandleFunc("GET "+o+"/correlations/{id}", s.authn(s.getCorrelation))
	mux.HandleFunc("GET "+o+"/fault-experiments", s.authn(s.listFaultExperiments))
	mux.HandleFunc("POST "+o+"/fault-experiments", s.authn(s.createFaultExperiment))
	mux.HandleFunc("GET "+o+"/fault-experiments/{id}", s.authn(s.getFaultExperiment))
	mux.HandleFunc("POST "+o+"/fault-experiments/{id}/approve", s.authn(s.decideFaultExperiment(true)))
	mux.HandleFunc("POST "+o+"/fault-experiments/{id}/reject", s.authn(s.decideFaultExperiment(false)))
	mux.HandleFunc("GET "+o+"/analyses", s.authn(s.listAnalyses))
	mux.HandleFunc("POST "+o+"/analyses", s.authn(s.startAnalysis))
	mux.HandleFunc("GET "+o+"/analyses/{id}", s.authn(s.getAnalysis))
	mux.HandleFunc("GET "+o+"/failover/plans", s.authn(s.listFailoverPlans))
	mux.HandleFunc("POST "+o+"/failover/plans", s.authn(s.createFailoverPlan))
	mux.HandleFunc("GET "+o+"/failover/plans/{id}", s.authn(s.getFailoverPlan))
	mux.HandleFunc("POST "+o+"/failover/plans/{id}/runs", s.authn(s.startFailoverRun))
	mux.HandleFunc("GET "+o+"/failover/runs/{id}", s.authn(s.getFailoverRun))
	mux.HandleFunc("POST "+o+"/failover/runs/{id}/confirm", s.authn(s.confirmFailoverStep))
	mux.HandleFunc("POST "+o+"/failover/runs/{id}/abort", s.authn(s.abortFailoverRun))
	mux.HandleFunc("GET "+o+"/ml/training-runs", s.authn(s.listTrainingRuns))
	mux.HandleFunc("POST "+o+"/ml/training-runs", s.authn(s.startTrainingRun))
	mux.HandleFunc("GET "+o+"/ml/training-runs/{id}", s.authn(s.getTrainingRun))
	mux.HandleFunc("POST "+o+"/ml/training-runs/{id}/cancel", s.authn(s.cancelTrainingRun))
	mux.HandleFunc("GET "+o+"/ml/training-settings", s.authn(s.getTrainingSettings))
	mux.HandleFunc("PUT "+o+"/ml/training-settings", s.authn(s.putTrainingSettings))
	mux.HandleFunc("GET "+o+"/doc-builds", s.authn(s.listDocBuilds))
	mux.HandleFunc("POST "+o+"/doc-builds", s.authn(s.startDocBuild))
	mux.HandleFunc("GET "+o+"/doc-builds/{id}", s.authn(s.getDocBuild))
	mux.HandleFunc("GET "+o+"/doc-builds/{id}/site", s.authn(s.downloadDocBuild))
	mux.HandleFunc("GET "+o+"/builds", s.authn(s.listDocBuilds))
	mux.HandleFunc("POST "+o+"/builds", s.authn(s.startDocBuild))
	mux.HandleFunc("GET "+o+"/builds/{id}", s.authn(s.getDocBuild))
	mux.HandleFunc("GET "+o+"/builds/{id}/artifact", s.authn(s.downloadDocBuild))
	mux.HandleFunc("GET "+o+"/tree-migrations", s.authn(s.listTreeMigrations))
	mux.HandleFunc("POST "+o+"/tree-migrations", s.authn(s.createTreeMigration))
	mux.HandleFunc("GET "+o+"/tree-migrations/{id}", s.authn(s.getTreeMigration))
	mux.HandleFunc("GET "+o+"/tree-migrations/{id}/files", s.authn(s.treeMigrationFiles))
	mux.HandleFunc("POST "+o+"/tree-migrations/{id}/sync", s.authn(s.syncTreeMigration))
	mux.HandleFunc("POST "+o+"/tree-migrations/{id}/verify", s.authn(s.verifyTreeMigration))
	mux.HandleFunc("POST "+o+"/tree-migrations/{id}/cutover", s.authn(s.cutoverTreeMigration))
	mux.HandleFunc("POST "+o+"/tree-migrations/{id}/cutover/decision", s.authn(s.decideTreeCutover))
	mux.HandleFunc("GET "+o+"/registry-migrations", s.authn(s.listRepoMigrations("oci")))
	mux.HandleFunc("POST "+o+"/registry-migrations", s.authn(s.createRepoMigration("oci")))
	mux.HandleFunc("GET "+o+"/registry-migrations/{id}", s.authn(s.getRepoMigration("oci")))
	mux.HandleFunc("POST "+o+"/registry-migrations/{id}/sync", s.authn(s.passRepoMigration("oci", false)))
	mux.HandleFunc("POST "+o+"/registry-migrations/{id}/verify", s.authn(s.passRepoMigration("oci", true)))
	mux.HandleFunc("POST "+o+"/registry-migrations/{id}/cutover", s.authn(s.cutoverRepoMigration("oci")))
	mux.HandleFunc("POST "+o+"/registry-migrations/{id}/cutover/decision", s.authn(s.decideRepoMigration("oci")))
	mux.HandleFunc("GET "+o+"/git-migrations", s.authn(s.listRepoMigrations("git")))
	mux.HandleFunc("POST "+o+"/git-migrations", s.authn(s.createRepoMigration("git")))
	mux.HandleFunc("GET "+o+"/git-migrations/{id}", s.authn(s.getRepoMigration("git")))
	mux.HandleFunc("POST "+o+"/git-migrations/{id}/sync", s.authn(s.passRepoMigration("git", false)))
	mux.HandleFunc("POST "+o+"/git-migrations/{id}/verify", s.authn(s.passRepoMigration("git", true)))
	mux.HandleFunc("POST "+o+"/git-migrations/{id}/cutover", s.authn(s.cutoverRepoMigration("git")))
	mux.HandleFunc("POST "+o+"/git-migrations/{id}/cutover/decision", s.authn(s.decideRepoMigration("git")))
	mux.HandleFunc("GET "+o+"/monitoring-migrations", s.authn(s.listRepoMigrations("grafana")))
	mux.HandleFunc("POST "+o+"/monitoring-migrations", s.authn(s.createRepoMigration("grafana")))
	mux.HandleFunc("GET "+o+"/monitoring-migrations/{id}", s.authn(s.getRepoMigration("grafana")))
	mux.HandleFunc("POST "+o+"/monitoring-migrations/{id}/sync", s.authn(s.passRepoMigration("grafana", false)))
	mux.HandleFunc("POST "+o+"/monitoring-migrations/{id}/verify", s.authn(s.passRepoMigration("grafana", true)))
	mux.HandleFunc("POST "+o+"/monitoring-migrations/{id}/cutover", s.authn(s.cutoverRepoMigration("grafana")))
	mux.HandleFunc("POST "+o+"/monitoring-migrations/{id}/cutover/decision", s.authn(s.decideRepoMigration("grafana")))
	mux.HandleFunc("GET "+o+"/backup-migrations", s.authn(s.listRepoMigrations("restic")))
	mux.HandleFunc("POST "+o+"/backup-migrations", s.authn(s.createRepoMigration("restic")))
	mux.HandleFunc("GET "+o+"/backup-migrations/{id}", s.authn(s.getRepoMigration("restic")))
	mux.HandleFunc("POST "+o+"/backup-migrations/{id}/sync", s.authn(s.passRepoMigration("restic", false)))
	mux.HandleFunc("POST "+o+"/backup-migrations/{id}/verify", s.authn(s.passRepoMigration("restic", true)))
	mux.HandleFunc("POST "+o+"/backup-migrations/{id}/cutover", s.authn(s.cutoverRepoMigration("restic")))
	mux.HandleFunc("POST "+o+"/backup-migrations/{id}/cutover/decision", s.authn(s.decideRepoMigration("restic")))
	mux.HandleFunc("GET "+o+"/vm-migrations", s.authn(s.listRepoMigrations("vm")))
	mux.HandleFunc("POST "+o+"/vm-migrations", s.authn(s.createRepoMigration("vm")))
	mux.HandleFunc("GET "+o+"/vm-migrations/{id}", s.authn(s.getRepoMigration("vm")))
	mux.HandleFunc("POST "+o+"/vm-migrations/{id}/sync", s.authn(s.passRepoMigration("vm", false)))
	mux.HandleFunc("POST "+o+"/vm-migrations/{id}/verify", s.authn(s.passRepoMigration("vm", true)))
	mux.HandleFunc("POST "+o+"/vm-migrations/{id}/cutover", s.authn(s.cutoverRepoMigration("vm")))
	mux.HandleFunc("POST "+o+"/vm-migrations/{id}/cutover/decision", s.authn(s.decideRepoMigration("vm")))
	mux.HandleFunc("GET "+o+"/hybrid/machines", s.authn(s.listFleet))
	mux.HandleFunc("POST "+o+"/hybrid/actions", s.authn(s.fleetAction))
	mux.HandleFunc("GET "+o+"/k8s-migrations", s.authn(s.listRepoMigrations("k8s")))
	mux.HandleFunc("POST "+o+"/k8s-migrations", s.authn(s.createRepoMigration("k8s")))
	mux.HandleFunc("GET "+o+"/k8s-migrations/{id}", s.authn(s.getRepoMigration("k8s")))
	mux.HandleFunc("POST "+o+"/k8s-migrations/{id}/sync", s.authn(s.passRepoMigration("k8s", false)))
	mux.HandleFunc("POST "+o+"/k8s-migrations/{id}/verify", s.authn(s.passRepoMigration("k8s", true)))
	mux.HandleFunc("POST "+o+"/k8s-migrations/{id}/cutover", s.authn(s.cutoverRepoMigration("k8s")))
	mux.HandleFunc("POST "+o+"/k8s-migrations/{id}/cutover/decision", s.authn(s.decideRepoMigration("k8s")))
	mux.HandleFunc("GET "+o+"/brokerage/offerings", s.authn(s.listBrkOfferings))
	mux.HandleFunc("PUT "+o+"/brokerage/offerings", s.authn(s.putBrkOffering))
	mux.HandleFunc("POST "+o+"/brokerage/offerings/import", s.authn(s.importBrkOfferings))
	mux.HandleFunc("GET "+o+"/brokerage/marketplace/feeds", s.authn(s.listBrkFeeds))
	mux.HandleFunc("POST "+o+"/brokerage/marketplace/feeds", s.authn(s.subscribeBrkFeed))
	mux.HandleFunc("GET "+o+"/brokerage/marketplace/feeds/{id}", s.authn(s.getBrkFeed))
	mux.HandleFunc("POST "+o+"/brokerage/marketplace/feeds/{id}/refresh", s.authn(s.refreshBrkFeed))
	mux.HandleFunc("DELETE "+o+"/brokerage/marketplace/feeds/{id}", s.authn(s.deleteBrkFeed))
	mux.HandleFunc("GET "+o+"/brokerage/offerings/{id}", s.authn(s.getBrkOffering))
	mux.HandleFunc("POST "+o+"/brokerage/offerings/{id}/retire", s.authn(s.retireBrkOffering))
	mux.HandleFunc("POST "+o+"/brokerage/compare", s.authn(s.compareBrk))
	mux.HandleFunc("GET "+o+"/brokerage/settings", s.authn(s.getBrkSettings))
	mux.HandleFunc("PUT "+o+"/brokerage/settings", s.authn(s.putBrkSettings))
	mux.HandleFunc("GET "+o+"/brokerage/requests", s.authn(s.listBrkRequests))
	mux.HandleFunc("POST "+o+"/brokerage/requests", s.authn(s.createBrkRequest))
	mux.HandleFunc("GET "+o+"/brokerage/requests/{id}", s.authn(s.getBrkRequest))
	mux.HandleFunc("POST "+o+"/brokerage/requests/{id}/approve", s.authn(s.decideBrkRequest(true)))
	mux.HandleFunc("POST "+o+"/brokerage/requests/{id}/reject", s.authn(s.decideBrkRequest(false)))
	mux.HandleFunc("POST "+o+"/brokerage/requests/{id}/order", s.authn(s.orderBrkRequest))
	mux.HandleFunc("POST "+o+"/brokerage/requests/{id}/fulfil", s.authn(s.fulfilBrkRequest))
	mux.HandleFunc("POST "+o+"/brokerage/requests/{id}/cancel", s.authn(s.cancelBrkRequest))
	mux.HandleFunc("POST "+o+"/connections/{id}/messaging/overview", s.authn(s.msgOverview))
	mux.HandleFunc("POST "+o+"/connections/{id}/messaging/peek", s.authn(s.msgPeek))
	mux.HandleFunc("GET "+o+"/messaging/requests/{id}", s.authn(s.getMsgRequest))
	mux.HandleFunc("GET "+o+"/benchmarks/workloads", s.authn(s.benchWorkloads))
	mux.HandleFunc("GET "+o+"/benchmarks", s.authn(s.listBenchmarks))
	mux.HandleFunc("POST "+o+"/benchmarks", s.authn(s.createBenchmark))
	mux.HandleFunc("GET "+o+"/benchmarks/compare", s.authn(s.compareBenchRuns))
	mux.HandleFunc("GET "+o+"/benchmarks/runs/{id}", s.authn(s.getBenchRun))
	mux.HandleFunc("GET "+o+"/benchmarks/runs/{id}/report", s.authn(s.benchRunReport))
	mux.HandleFunc("GET "+o+"/benchmarks/{id}", s.authn(s.getBenchmark))
	mux.HandleFunc("DELETE "+o+"/benchmarks/{id}", s.authn(s.deleteBenchmark))
	mux.HandleFunc("POST "+o+"/benchmarks/{id}/runs", s.authn(s.runBenchmark))
	mux.HandleFunc("GET "+o+"/workspaces/settings", s.authn(s.getWorkspaceSettings))
	mux.HandleFunc("PUT "+o+"/workspaces/settings", s.authn(s.putWorkspaceSettings))
	mux.HandleFunc("POST "+o+"/workspaces/sweep", s.authn(s.sweepWorkspaces))
	mux.HandleFunc("DELETE "+o+"/workspaces/snapshots/{id}", s.authn(s.deleteWorkspaceSnapshot))
	mux.HandleFunc("GET "+o+"/workspaces", s.authn(s.listWorkspaces))
	mux.HandleFunc("POST "+o+"/workspaces", s.authn(s.createWorkspace))
	mux.HandleFunc("GET "+o+"/workspaces/{id}", s.authn(s.getWorkspace))
	mux.HandleFunc("DELETE "+o+"/workspaces/{id}", s.authn(s.workspaceAction("delete")))
	mux.HandleFunc("POST "+o+"/workspaces/{id}/start", s.authn(s.workspaceAction("start")))
	mux.HandleFunc("POST "+o+"/workspaces/{id}/stop", s.authn(s.workspaceAction("stop")))
	mux.HandleFunc("POST "+o+"/workspaces/{id}/extend", s.authn(s.extendWorkspace))
	mux.HandleFunc("GET "+o+"/workspaces/{id}/access", s.authn(s.workspaceAccess))
	mux.HandleFunc("POST "+o+"/workspaces/{id}/snapshots", s.authn(s.snapshotWorkspace))
	mux.HandleFunc("GET "+o+"/data/profiles", s.authn(s.listDataProfiles))
	mux.HandleFunc("POST "+o+"/data/profiles", s.authn(s.createDataProfile))
	mux.HandleFunc("GET "+o+"/data/profiles/{id}", s.authn(s.getDataProfile))
	mux.HandleFunc("PATCH "+o+"/data/profiles/{id}", s.authn(s.updateDataProfile))
	mux.HandleFunc("POST "+o+"/data/profiles/{id}/schema", s.authn(s.refreshDataSnapshot("schema")))
	mux.HandleFunc("GET "+o+"/data/profiles/{id}/schema", s.authn(s.latestDataSnapshot("schema")))
	mux.HandleFunc("POST "+o+"/data/profiles/{id}/health", s.authn(s.refreshDataSnapshot("health")))
	mux.HandleFunc("GET "+o+"/data/profiles/{id}/health", s.authn(s.latestDataSnapshot("health")))
	mux.HandleFunc("GET "+o+"/data/snapshots/{id}", s.authn(s.getDataSnapshot))
	mux.HandleFunc("GET "+o+"/data/profiles/{id}/classifications", s.authn(s.listDataClassifications))
	mux.HandleFunc("PUT "+o+"/data/profiles/{id}/classifications", s.authn(s.setDataClassification))
	mux.HandleFunc("POST "+o+"/data/profiles/{id}/queries", s.authn(s.submitDataQuery))
	mux.HandleFunc("POST "+o+"/data/profiles/{id}/imports", s.authn(s.importDataCSV))
	mux.HandleFunc("GET "+o+"/data/profiles/{id}/saved", s.authn(s.listSavedDataQueries))
	mux.HandleFunc("POST "+o+"/data/profiles/{id}/saved", s.authn(s.saveDataQuery))
	mux.HandleFunc("DELETE "+o+"/data/profiles/{id}/saved/{saved}", s.authn(s.deleteSavedDataQuery))
	mux.HandleFunc("POST "+o+"/data/classify", s.authn(s.classifyDataSQL))
	mux.HandleFunc("GET "+o+"/data/queries", s.authn(s.listDataQueries))
	mux.HandleFunc("GET "+o+"/data/queries/{id}", s.authn(s.getDataQuery))
	mux.HandleFunc("POST "+o+"/data/queries/{id}/approve", s.authn(s.decideDataQuery("approve")))
	mux.HandleFunc("POST "+o+"/data/queries/{id}/reject", s.authn(s.decideDataQuery("reject")))
	mux.HandleFunc("POST "+o+"/data/queries/{id}/cancel", s.authn(s.decideDataQuery("cancel")))
	mux.HandleFunc("GET "+o+"/data/queries/{id}/export", s.authn(s.exportDataQuery))
	mux.HandleFunc("GET "+o+"/apis", s.authn(s.listAPIs))
	mux.HandleFunc("POST "+o+"/apis", s.authn(s.createAPI))
	mux.HandleFunc("GET "+o+"/apis/{api}", s.authn(s.exploreAPI))
	mux.HandleFunc("GET "+o+"/apis/{api}/versions", s.authn(s.listAPIVersions))
	mux.HandleFunc("POST "+o+"/apis/{api}/versions", s.authn(s.importAPIVersion))
	mux.HandleFunc("GET "+o+"/apis/{api}/contract-checks", s.authn(s.listContractRuns))
	mux.HandleFunc("POST "+o+"/apis/{api}/contract-checks", s.authn(s.checkContract))
	mux.HandleFunc("POST "+o+"/commits", s.authn(s.recordCommits))
	mux.HandleFunc("GET "+o+"/trace", s.authn(s.traceIssue))
	mux.HandleFunc("GET "+o+"/repos", s.authn(s.listRepos))
	mux.HandleFunc("GET "+o+"/dependencies", s.authn(s.listDependencies))
	mux.HandleFunc("GET "+o+"/me/dashboard", s.authn(s.devDashboard))
	mux.HandleFunc("GET "+o+"/architecture", s.authn(s.architecture))
	mux.HandleFunc("GET "+o+"/export", s.authn(s.exportOrg))
	mux.HandleFunc("GET "+o+"/ops/services", s.authn(s.listOpsServices))
	mux.HandleFunc("POST "+o+"/ops/services", s.authn(s.createOpsService))
	mux.HandleFunc("GET "+o+"/ops/services/{id}", s.authn(s.getOpsService))
	mux.HandleFunc("PATCH "+o+"/ops/services/{id}", s.authn(s.updateOpsService))
	mux.HandleFunc("POST "+o+"/ops/services/{id}/dependencies", s.authn(s.addOpsDependency))
	mux.HandleFunc("DELETE "+o+"/ops/services/{id}/dependencies/{dep_id}", s.authn(s.removeOpsDependency))
	mux.HandleFunc("GET "+o+"/ops/services/{id}/sla", s.authn(s.opsServiceSLA))
	mux.HandleFunc("GET "+o+"/ops/service-map", s.authn(s.opsServiceMap))
	mux.HandleFunc("GET "+o+"/ops/health", s.authn(s.opsHealth))
	mux.HandleFunc("GET "+o+"/oncall/schedules", s.authn(s.listSchedules))
	mux.HandleFunc("POST "+o+"/oncall/schedules", s.authn(s.createSchedule))
	mux.HandleFunc("GET "+o+"/oncall/schedules/{id}", s.authn(s.getSchedule))
	mux.HandleFunc("GET "+o+"/oncall/schedules/{id}/shifts", s.authn(s.scheduleShifts))
	mux.HandleFunc("POST "+o+"/oncall/schedules/{id}/overrides", s.authn(s.addScheduleOverride))
	mux.HandleFunc("GET "+o+"/oncall/now", s.authn(s.onCallNow))
	mux.HandleFunc("GET "+o+"/escalation-policies", s.authn(s.listEscalationPolicies))
	mux.HandleFunc("POST "+o+"/escalation-policies", s.authn(s.createEscalationPolicy))
	mux.HandleFunc("GET "+o+"/escalation-policies/{id}", s.authn(s.getEscalationPolicy))
	mux.HandleFunc("GET "+o+"/alert-rules", s.authn(s.listAlertRules))
	mux.HandleFunc("POST "+o+"/alert-rules", s.authn(s.createAlertRule))
	mux.HandleFunc("PATCH "+o+"/alert-rules/{id}", s.authn(s.updateAlertRule))
	mux.HandleFunc("GET "+o+"/alerts", s.authn(s.listAlerts))
	mux.HandleFunc("POST "+o+"/alerts", s.authn(s.postAlerts))
	mux.HandleFunc("POST "+o+"/alerts/alertmanager", s.authn(s.postAlertmanager))
	mux.HandleFunc("GET "+o+"/alerts/{id}", s.authn(s.getAlert))
	mux.HandleFunc("POST "+o+"/alerts/{id}/ack", s.authn(s.ackAlert))
	mux.HandleFunc("POST "+o+"/alerts/{id}/resolve", s.authn(s.resolveAlert))
	mux.HandleFunc("GET "+o+"/incidents", s.authn(s.listIncidents))
	mux.HandleFunc("POST "+o+"/incidents", s.authn(s.createIncident))
	mux.HandleFunc("GET "+o+"/incidents/{id}", s.authn(s.getIncident))
	mux.HandleFunc("PATCH "+o+"/incidents/{id}", s.authn(s.updateIncident))
	mux.HandleFunc("POST "+o+"/incidents/{id}/status", s.authn(s.setIncidentStatus))
	mux.HandleFunc("POST "+o+"/incidents/{id}/assign", s.authn(s.assignIncident))
	mux.HandleFunc("POST "+o+"/incidents/{id}/notes", s.authn(s.addIncidentNote))
	mux.HandleFunc("GET "+o+"/incidents/{id}/correlation", s.authn(s.incidentCorrelation))
	mux.HandleFunc("POST "+o+"/incidents/{id}/close", s.authn(s.closeIncident))
	mux.HandleFunc("POST "+o+"/incidents/{id}/runbooks", s.authn(s.startIncidentRunbook))
	mux.HandleFunc("POST "+o+"/incidents/{id}/runbooks/{exec_id}/steps/{index}", s.authn(s.completeRunbookStep))
	mux.HandleFunc("POST "+o+"/incidents/{id}/postmortem", s.authn(s.startPostmortem))
	mux.HandleFunc("GET "+o+"/incidents/{id}/postmortem", s.authn(s.getPostmortem))
	mux.HandleFunc("PUT "+o+"/incidents/{id}/postmortem", s.authn(s.editPostmortem))
	mux.HandleFunc("POST "+o+"/incidents/{id}/postmortem/submit", s.authn(s.submitPostmortem))
	mux.HandleFunc("POST "+o+"/incidents/{id}/postmortem/publish", s.authn(s.publishPostmortem))
	mux.HandleFunc("POST "+o+"/incidents/{id}/postmortem/actions", s.authn(s.addPostmortemAction))
	mux.HandleFunc("GET "+o+"/ops-tasks", s.authn(s.listOpsTasks))
	mux.HandleFunc("POST "+o+"/ops-tasks", s.authn(s.createOpsTask))
	mux.HandleFunc("PATCH "+o+"/ops-tasks/{id}", s.authn(s.updateOpsTask))
	mux.HandleFunc("GET "+o+"/runbooks", s.authn(s.listRunbooks))
	mux.HandleFunc("POST "+o+"/runbooks", s.authn(s.saveRunbook))
	mux.HandleFunc("GET "+o+"/runbooks/{id}", s.authn(s.getRunbook))
	mux.HandleFunc("GET "+o+"/slos", s.authn(s.listSLOs))
	mux.HandleFunc("POST "+o+"/slos", s.authn(s.createSLO))
	mux.HandleFunc("GET "+o+"/slos/{id}", s.authn(s.getSLO))
	mux.HandleFunc("POST "+o+"/slos/{id}/samples", s.authn(s.addSLOSamples))
	mux.HandleFunc("GET "+o+"/migrations", s.authn(s.listMigrations))
	mux.HandleFunc("POST "+o+"/migrations", s.authn(s.createMigration))
	mux.HandleFunc("GET "+o+"/migrations/{id}", s.authn(s.getMigration))
	mux.HandleFunc("POST "+o+"/migrations/{id}/assess", s.authn(s.assessMigration))
	mux.HandleFunc("POST "+o+"/migrations/{id}/provision-target", s.authn(s.provisionMigrationTarget))
	mux.HandleFunc("GET "+o+"/migrations/{id}/mappings", s.authn(s.listMappings))
	mux.HandleFunc("PUT "+o+"/migrations/{id}/mapping", s.authn(s.putMapping))
	mux.HandleFunc("POST "+o+"/migrations/{id}/mappings/{version}/approve", s.authn(s.approveMapping))
	mux.HandleFunc("POST "+o+"/migrations/{id}/waves", s.authn(s.createWave))
	mux.HandleFunc("POST "+o+"/migrations/{id}/waves/{wid}/runs", s.authn(s.startMigrationRun))
	mux.HandleFunc("POST "+o+"/migrations/{id}/waves/{wid}/redrive", s.authn(s.redriveWave))
	mux.HandleFunc("GET "+o+"/migrations/{id}/runs/{rid}", s.authn(s.getMigrationRun))
	mux.HandleFunc("POST "+o+"/migrations/{id}/runs/{rid}/pause", s.authn(s.pauseMigrationRun))
	mux.HandleFunc("POST "+o+"/migrations/{id}/runs/{rid}/resume", s.authn(s.resumeMigrationRun))
	mux.HandleFunc("GET "+o+"/migrations/{id}/rejects", s.authn(s.listMigrationRejects))
	mux.HandleFunc("GET "+o+"/migrations/{id}/readiness", s.authn(s.migrationReadiness))
	mux.HandleFunc("POST "+o+"/migrations/{id}/cutover", s.authn(s.requestCutover))
	mux.HandleFunc("POST "+o+"/migrations/{id}/decommission", s.authn(s.requestDecommission))
	mux.HandleFunc("POST "+o+"/migrations/{id}/approvals/{aid}/decide", s.authn(s.decideMigrationApproval))
	mux.HandleFunc("GET "+o+"/migrations/{id}/rollback-plan", s.authn(s.migrationRollbackPlan))
	mux.HandleFunc("POST "+o+"/migrations/{id}/rollback", s.authn(s.rollbackMigration))
	mux.HandleFunc("GET "+o+"/migrations/{id}/report", s.authn(s.migrationReport))
	mux.HandleFunc("GET "+o+"/events/stream", s.authn(s.eventStream))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { httpx.Fail(w, r, httpx.ErrNotFound) })

	// Worker API (execution plane → control plane).
	mux.HandleFunc("POST /worker/v1/enroll", s.workerEnroll)
	mux.HandleFunc("POST /worker/v1/renew", s.workerRenew)
	mux.HandleFunc("GET /api/v1/platform/secret-grants", s.authn(s.listSecretGrants))
	mux.HandleFunc("POST /api/v1/platform/secret-grants", s.authn(s.addSecretGrant))
	mux.HandleFunc("DELETE /api/v1/platform/secret-grants/{id}", s.authn(s.removeSecretGrant))
	mux.HandleFunc("GET /api/v1/platform/license", s.authn(s.getLicense))
	mux.HandleFunc("PUT /api/v1/platform/license", s.authn(s.putLicense))
	mux.HandleFunc("GET /api/v1/platform/updates", s.authn(s.listUpdates))
	mux.HandleFunc("POST /api/v1/platform/updates", s.authn(s.requestUpdate))
	mux.HandleFunc("GET /api/v1/platform/updates/{id}", s.authn(s.getUpdate))
	mux.HandleFunc("PUT /api/v1/platform/updates/{id}/backup", s.authn(s.setUpdateBackup))
	mux.HandleFunc("POST /api/v1/platform/updates/{id}/approve", s.authn(s.approveUpdate))
	mux.HandleFunc("POST /api/v1/platform/updates/{id}/start", s.authn(s.startUpdate))
	mux.HandleFunc("POST /api/v1/platform/updates/{id}/cancel", s.authn(s.cancelUpdate))
	mux.HandleFunc("DELETE /api/v1/platform/license", s.authn(s.deleteLicense))
	mux.HandleFunc("GET /api/v1/platform/workers", s.authn(s.listWorkers))
	mux.HandleFunc("POST /api/v1/platform/workers/enrollments", s.authn(s.createWorkerEnrollment))
	mux.HandleFunc("POST /api/v1/platform/workers/{id}/revoke", s.authn(s.revokeWorker))
	mux.HandleFunc("GET "+o+"/edge-agents", s.authn(s.listEdgeAgents))
	mux.HandleFunc("POST "+o+"/edge-agents/enrollments", s.authn(s.createEdgeEnrollment))
	mux.HandleFunc("POST "+o+"/edge-agents/{id}/revoke", s.authn(s.revokeEdgeAgent))
	mux.HandleFunc("POST /worker/v1/claim", s.worker(s.workerClaim))
	mux.HandleFunc("POST /worker/v1/runnable", s.worker(s.workerRunnable))
	mux.HandleFunc("POST /worker/v1/jobs/{id}/heartbeat", s.worker(s.workerHeartbeat))
	mux.HandleFunc("POST /worker/v1/jobs/{id}/credentials", s.worker(s.workerCredentials))
	mux.HandleFunc("POST /worker/v1/jobs/{id}/complete", s.worker(s.workerComplete))
	mux.HandleFunc("POST /worker/v1/jobs/{id}/fail", s.worker(s.workerFail))
	mux.HandleFunc("POST /worker/v1/jobs/{id}/backup-artifact", s.worker(s.workerPutArtifact))
	mux.HandleFunc("GET /worker/v1/jobs/{id}/backup-artifact", s.worker(s.workerGetArtifact))
	mux.HandleFunc("GET /worker/v1/jobs/{id}/evidence-blob", s.worker(s.workerEvidenceBlob))
	mux.HandleFunc("POST /worker/v1/jobs/{id}/build-artifact", s.worker(s.workerPutDocArtifact))
	mux.HandleFunc("POST /worker/v1/jobs/{id}/extension", s.worker(s.workerExtension))

	mux.Handle("/", s.web())

	rl := httpx.NewRateLimiter(s.Cfg.RateLimitPerMin, time.Minute)
	shed := &httpx.LoadShedder{Max: int64(s.Cfg.MaxInFlight)}
	return httpx.Chain(mux, httpx.RequestContext(s.Log), shed.Middleware, httpx.SecurityHeaders, httpx.CORS(s.Cfg.AllowedOrigins), rl.Middleware, s.Tracer.Middleware)
}

func bearer(r *http.Request) string {
	a := r.Header.Get("Authorization")
	if len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
		return strings.TrimSpace(a[7:])
	}
	return ""
}

// credential is the caller's session or API token.
func credential(r *http.Request) string {
	tok := bearer(r)
	if tok == "" && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events/stream") {
		tok = r.URL.Query().Get("access_token") // EventSource cannot set headers
	}
	return tok
}

// authn requires a valid session or API token.
func (s *Server) authn(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := credential(r)
		if tok == "" {
			httpx.Fail(w, r, httpx.ErrUnauthenticated)
			return
		}
		p, err := s.Identity.Resolve(r.Context(), tok)
		if errors.Is(err, identity.ErrInvalidCredentials) {
			httpx.Fail(w, r, httpx.ErrUnauthenticated)
			return
		}
		if err != nil { // the token could not be checked: that must not sign anybody out
			httpx.Fail(w, r, err)
			return
		}
		httpx.CredentialAccepted(r.Context())
		next(w, r.WithContext(context.WithValue(r.Context(), keyPrincipal, p)))
	}
}

// tenantCtx is a resolved, authorized organization context.
type tenantCtx struct {
	Org  *tenancy.Org
	P    *identity.Principal
	Role string // the membership's role; what goes beyond it for a while is in extra
	// extra is authority in force now: emergency access, and the people the caller stands in for.
	extra []authority.Extra
	// standIns is set where a handler can tell whose request is decided; see tenantCtx.decides.
	standIns bool
}

func (t *tenantCtx) actor() string { return t.P.Actor() }

func (t *tenantCtx) actorKind() string { return t.P.Kind }

// scopes returns API-token scopes (nil for sessions) for secondary permission checks.
func (t *tenantCtx) scopes() []string {
	if t.P.Kind == "api_token" {
		return t.P.Scopes
	}
	return nil
}

// subject is the caller as the authorization rules see it.
func (t *tenantCtx) subject() authz.Subject {
	var also []authz.Extra
	for _, x := range t.extra {
		if x.ForUser == "" || t.standIns {
			also = append(also, x.Extra)
		}
	}
	return authz.Subject{Role: t.Role, Scopes: t.scopes(), Service: t.P.Service, Also: also}
}

// org resolves the {org} path segment and checks perm. On denial it writes the response,
// audits the denial and returns nil.
func (s *Server) org(w http.ResponseWriter, r *http.Request, perm string) *tenantCtx {
	t := s.member(w, r)
	if t == nil {
		return nil
	}
	d := authz.Check(t.subject(), perm)
	metrics.AuthzDecisions.WithLabelValues(perm, map[bool]string{true: "allow", false: "deny"}[d.Allowed]).Inc()
	if !d.Allowed {
		s.deny(w, r, t, perm, d.Reason, 403)
		return nil
	}
	return t
}

// member resolves the caller's membership in the path's organization without checking a
// permission; callers must decide. Non-members get 404.
func (s *Server) member(w http.ResponseWriter, r *http.Request) *tenantCtx {
	p := principal(r)
	var o *tenancy.Org
	var extra []authority.Extra
	err := s.DB.System(r.Context(), func(tx pgx.Tx) error {
		var err error
		if o, err = tenancy.ResolveMembership(r.Context(), tx, r.PathValue("org"), p.UserID); err != nil {
			return err
		}
		extra, err = extraOf(r.Context(), tx, p, o.ID)
		return err
	})
	if err != nil {
		httpx.Fail(w, r, missing(err, httpx.ErrNotFound))
		return nil
	}
	if !p.InOrg(o.ID) {
		httpx.Fail(w, r, httpx.ErrNotFound)
		return nil
	}
	if p.Kind == "user" && o.SecondFactorRequired && secondFactorMissing(p, o.ID) {
		httpx.Fail(w, r, httpx.Errorf(403, "second_factor_required", "this organization asks for a second factor; set one up under your account"))
		return nil
	}
	return &tenantCtx{Org: o, P: p, Role: o.Role, extra: extra, standIns: r.Context().Value(standInsKey{}) != nil}
}

// deny audits and writes an authorization refusal.
func (s *Server) deny(w http.ResponseWriter, r *http.Request, t *tenantCtx, perm, reason string, code int) {
	_ = s.DB.InTenant(r.Context(), t.Org.ID, func(tx pgx.Tx) error {
		_, err := audit.Append(r.Context(), tx, t.Org.ID, t.Org.CellID, audit.Entry{Actor: t.P.Actor(), ActorKind: t.P.Kind, Action: "authz.denied",
			Target: r.Method + " " + r.URL.Path, Outcome: "denied", RequestID: logx.RequestID(r.Context()), Payload: map[string]any{"permission": perm, "reason": reason}})
		return err
	})
	kind := "forbidden"
	if code == 503 {
		kind = "unavailable"
	}
	e := httpx.Errorf(code, kind, "%s", reason)
	e.Details = map[string]any{"permission": perm}
	httpx.Fail(w, r, e)
}

// tx runs fn in the tenant's RLS-scoped transaction.
func (s *Server) tx(r *http.Request, t *tenantCtx, fn func(tx pgx.Tx) error) error {
	return s.limitedTx(r.Context(), t.Org.ID, fn)
}

func (s *Server) auditTx(r *http.Request, tx pgx.Tx, t *tenantCtx, action, target string, payload map[string]any) error {
	_, err := audit.Append(r.Context(), tx, t.Org.ID, t.Org.CellID, audit.Entry{Actor: t.actor(), ActorKind: t.actorKind(), Action: action,
		Target: target, Outcome: "success", RequestID: logx.RequestID(r.Context()), Payload: payload})
	return err
}

// missing returns absent when err says that something does not exist, and err itself when it could
// not be looked up, so that an outage is never reported as "not found".
func missing(err error, absent *httpx.Error) error {
	if errors.Is(err, db.ErrNotFound) || errors.Is(err, pgx.ErrNoRows) {
		return absent
	}
	return err
}

// mapErr converts domain errors to API errors.
func mapErr(err error) error {
	var inv *change.ErrInvalid
	var conf *change.ErrConflict
	var forb *change.ErrForbidden
	var ngerr *secrets.NotGrantedError
	var verr *blueprint.ValidationError
	var rerr *resource.Error
	var ierr *inventory.Error
	var cerr *reconcile.Error
	var nrep *workflow.ErrNotReplayable
	var terr *tenancy.Error
	var aerr *access.Error
	var auerr *authority.Error
	var iinv *identity.ErrInvalid
	var dadm *discovery.AdminError
	var ferr *finops.Error
	var berr *backup.Error
	var merr *migration.Error
	var oerr *ops.Error
	var cerr2 *compliance.Error
	var drerr *dr.Error
	var scerr *supplychain.Error
	var dlerr *delivery.Error
	var qerr *quality.Error
	var rmerr *remote.Error
	var fderr *federation.Error
	var orerr *oracle.Error
	var memerr *memory.Error
	var dperr *devportal.Error
	var dxerr *dataexp.Error
	var pmerr *pm.Error
	var exterr *extensions.Error
	var aierr *ai.Error
	var brkerr *brokerage.Error
	var trferr *transfer.Error
	var obserr *observe.Error
	var dberr *docbuild.Error
	var mlerr *mlops.Error
	var foerr *failover.Error
	var anerr *analysis.Error
	var cxerr *chaos.Error
	var rderr *readiness.Error
	var smerr *secretmig.Error
	var pverr *preview.Error
	var evverr *evidencevault.Error
	var rerr2 *relauthz.Error
	var lerr *lineage.Error
	var rierr *repoinit.Error
	var okerr *opskit.Error
	var prerr *product.Error
	var dserr *dataset.Error
	var wierr *workimport.Error
	var sserr *selfservice.Error
	var evoerr *evolution.Error
	var egerr *envguard.Error
	var dmerr *dnsmig.Error
	var cimerr *cimig.Error
	var agrerr *agentrun.Error
	var aeverr *aieval.Error
	var coxerr *coexist.Error
	var interr *intent.Error
	var arerr *artifactrepo.Error
	var bmerr *benchmark.Error
	var wserr *workspace.Error
	var polerr *policy.Error
	var poltest *policy.TestFailure
	var quotaErr *quota.Exceeded
	if errors.As(err, &quotaErr) {
		return httpx.Errorf(409, "quota_exceeded", "%s", quotaErr.Error())
	}
	switch {
	case errors.Is(err, identity.ErrSecondFactorNeeded):
		return httpx.Errorf(401, "second_factor_needed", "%s", err.Error())
	case errors.Is(err, identity.ErrWrongCode):
		return httpx.Errorf(401, "wrong_code", "%s", err.Error())
	case errors.Is(err, nexus.ErrNotFound):
		return httpx.ErrNotFound
	case errors.Is(err, nexus.ErrScenario):
		return httpx.Errorf(400, "invalid_request", "%s", err.Error())
	case errors.As(err, &poltest):
		return &httpx.Error{Status: 422, Code: "policy_tests_failed", Message: poltest.Error(), Details: map[string]any{"tests": poltest.Results}}
	case errors.As(err, &polerr):
		return httpx.Errorf(polerr.Code, errCode(polerr.Code), "%s", polerr.Msg)
	case errors.As(err, &auerr):
		return httpx.Errorf(auerr.Code, errCode(auerr.Code), "%s", auerr.Msg)
	case errors.As(err, &wserr):
		return httpx.Errorf(wserr.Code, errCode(wserr.Code), "%s", wserr.Msg)
	case errors.As(err, &bmerr):
		return httpx.Errorf(bmerr.Code, errCode(bmerr.Code), "%s", bmerr.Msg)
	case errors.As(err, &trferr):
		return httpx.Errorf(trferr.Code, errCode(trferr.Code), "%s", trferr.Msg)
	case errors.As(err, &obserr):
		return httpx.Errorf(obserr.Code, errCode(obserr.Code), "%s", obserr.Msg)
	case errors.As(err, &dberr):
		return httpx.Errorf(dberr.Code, errCode(dberr.Code), "%s", dberr.Msg)
	case errors.As(err, &mlerr):
		return httpx.Errorf(mlerr.Code, errCode(mlerr.Code), "%s", mlerr.Msg)
	case errors.As(err, &cxerr):
		return httpx.Errorf(cxerr.Code, errCode(cxerr.Code), "%s", cxerr.Msg)
	case errors.As(err, &rderr):
		return httpx.Errorf(rderr.Code, errCode(rderr.Code), "%s", rderr.Msg)
	case errors.As(err, &smerr):
		return httpx.Errorf(smerr.Code, errCode(smerr.Code), "%s", smerr.Msg)
	case errors.As(err, &pverr):
		return httpx.Errorf(pverr.Code, errCode(pverr.Code), "%s", pverr.Msg)
	case errors.As(err, &evverr):
		return httpx.Errorf(evverr.Code, errCode(evverr.Code), "%s", evverr.Msg)
	case errors.As(err, &rerr2):
		return httpx.Errorf(rerr2.Code, errCode(rerr2.Code), "%s", rerr2.Msg)
	case errors.As(err, &lerr):
		return httpx.Errorf(lerr.Code, errCode(lerr.Code), "%s", lerr.Msg)
	case errors.As(err, &rierr):
		return httpx.Errorf(rierr.Code, errCode(rierr.Code), "%s", rierr.Msg)
	case errors.As(err, &prerr):
		return httpx.Errorf(prerr.Code, errCode(prerr.Code), "%s", prerr.Msg)
	case errors.As(err, &dserr):
		return httpx.Errorf(dserr.Code, errCode(dserr.Code), "%s", dserr.Msg)
	case errors.As(err, &wierr):
		return httpx.Errorf(wierr.Code, errCode(wierr.Code), "%s", wierr.Msg)
	case errors.As(err, &sserr):
		return httpx.Errorf(sserr.Code, errCode(sserr.Code), "%s", sserr.Msg)
	case errors.As(err, &evoerr):
		return httpx.Errorf(evoerr.Code, errCode(evoerr.Code), "%s", evoerr.Msg)
	case errors.As(err, &egerr):
		return httpx.Errorf(egerr.Code, errCode(egerr.Code), "%s", egerr.Msg)
	case errors.As(err, &cimerr):
		return httpx.Errorf(cimerr.Code, errCode(cimerr.Code), "%s", cimerr.Msg)
	case errors.As(err, &agrerr):
		return httpx.Errorf(agrerr.Code, errCode(agrerr.Code), "%s", agrerr.Msg)
	case errors.As(err, &aeverr):
		return httpx.Errorf(aeverr.Code, errCode(aeverr.Code), "%s", aeverr.Msg)
	case errors.As(err, &dmerr):
		return httpx.Errorf(dmerr.Code, errCode(dmerr.Code), "%s", dmerr.Msg)
	case errors.As(err, &coxerr):
		return httpx.Errorf(coxerr.Code, errCode(coxerr.Code), "%s", coxerr.Msg)
	case errors.As(err, &arerr):
		return httpx.Errorf(arerr.Code, errCode(arerr.Code), "%s", arerr.Msg)
	case errors.As(err, &interr):
		return httpx.Errorf(interr.Code, errCode(interr.Code), "%s", interr.Msg)
	case errors.As(err, &okerr):
		return httpx.Errorf(okerr.Code, errCode(okerr.Code), "%s", okerr.Msg)
	case errors.As(err, &anerr):
		return httpx.Errorf(anerr.Code, errCode(anerr.Code), "%s", anerr.Msg)
	case errors.As(err, &foerr):
		return httpx.Errorf(foerr.Code, errCode(foerr.Code), "%s", foerr.Msg)
	case errors.As(err, &brkerr):
		return httpx.Errorf(brkerr.Code, errCode(brkerr.Code), "%s", brkerr.Msg)
	case errors.As(err, &aierr):
		return httpx.Errorf(aierr.Code, aiErrCode(aierr.Code), "%s", aierr.Msg)
	case errors.As(err, &exterr):
		return httpx.Errorf(exterr.Code, errCode(exterr.Code), "%s", exterr.Msg)
	case errors.As(err, &pmerr):
		return httpx.Errorf(pmerr.Code, errCode(pmerr.Code), "%s", pmerr.Msg)
	case errors.As(err, &dxerr):
		return httpx.Errorf(dxerr.Code, errCode(dxerr.Code), "%s", dxerr.Msg)
	case errors.As(err, &dperr):
		return httpx.Errorf(dperr.Code, errCode(dperr.Code), "%s", dperr.Msg)
	case errors.As(err, &memerr):
		return httpx.Errorf(memerr.Code, errCode(memerr.Code), "%s", memerr.Msg)
	case errors.As(err, &orerr):
		return httpx.Errorf(orerr.Code, errCode(orerr.Code), "%s", orerr.Msg)
	case errors.As(err, &fderr):
		return httpx.Errorf(fderr.Code, errCode(fderr.Code), "%s", fderr.Msg)
	case errors.As(err, &rmerr):
		return httpx.Errorf(rmerr.Code, errCode(rmerr.Code), "%s", rmerr.Msg)
	case errors.As(err, &qerr):
		return httpx.Errorf(qerr.Code, errCode(qerr.Code), "%s", qerr.Msg)
	case errors.As(err, &dlerr):
		return httpx.Errorf(dlerr.Code, errCode(dlerr.Code), "%s", dlerr.Msg)
	case errors.As(err, &scerr):
		return httpx.Errorf(scerr.Code, errCode(scerr.Code), "%s", scerr.Msg)
	case errors.As(err, &drerr):
		return httpx.Errorf(drerr.Code, errCode(drerr.Code), "%s", drerr.Msg)
	case errors.As(err, &cerr2):
		return httpx.Errorf(cerr2.Code, errCode(cerr2.Code), "%s", cerr2.Msg)
	case errors.As(err, &oerr):
		return httpx.Errorf(oerr.Code, errCode(oerr.Code), "%s", oerr.Msg)
	case errors.As(err, &merr):
		e := httpx.Errorf(merr.Code, errCode(merr.Code), "%s", merr.Msg)
		if merr.Details != nil {
			e.Details = merr.Details
		}
		return e
	case errors.As(err, &berr):
		return httpx.Errorf(berr.Code, errCode(berr.Code), "%s", berr.Msg)
	case errors.Is(err, backup.ErrTampered):
		return httpx.Errorf(422, "artifact_tampered", "backup artifact failed integrity checks")
	case errors.Is(err, db.ErrNotFound), errors.Is(err, pgx.ErrNoRows):
		return httpx.ErrNotFound
	case errors.As(err, &inv):
		return httpx.Errorf(400, "invalid", "%s", inv.Msg)
	case errors.As(err, &conf):
		return httpx.Errorf(409, "conflict", "%s", conf.Msg)
	case errors.As(err, &forb):
		return httpx.Errorf(403, "forbidden", "%s", forb.Msg)
	case db.IsUniqueViolation(err):
		return httpx.Errorf(409, "conflict", "already exists")
	case errors.As(err, &verr):
		e := httpx.Errorf(400, "invalid_blueprint", "%s", verr.Error())
		e.Details = map[string]any{"problems": verr.Problems}
		return e
	case errors.As(err, &rerr):
		code := map[int]string{400: "invalid", 403: "forbidden", 409: "conflict"}[rerr.Code]
		return httpx.Errorf(rerr.Code, code, "%s", rerr.Msg)
	case errors.As(err, &ierr):
		return httpx.Errorf(ierr.Code, errCode(ierr.Code), "%s", ierr.Msg)
	case errors.As(err, &cerr):
		return httpx.Errorf(cerr.Code, errCode(cerr.Code), "%s", cerr.Msg)
	case errors.As(err, &terr):
		return httpx.Errorf(terr.Code, errCode(terr.Code), "%s", terr.Msg)
	case errors.As(err, &ferr):
		code := errCode(ferr.Code)
		if ferr.Code == 409 && strings.HasPrefix(ferr.Msg, "over budget") {
			code = "budget_exceeded"
		}
		e := httpx.Errorf(ferr.Code, code, "%s", ferr.Msg)
		if ferr.Details != nil {
			e.Details = ferr.Details
		}
		return e
	case errors.As(err, &aerr):
		return httpx.Errorf(aerr.Code, errCode(aerr.Code), "%s", aerr.Msg)
	case errors.As(err, &ngerr):
		return httpx.Errorf(403, "secret_ref_not_granted", "%s", ngerr.Error())
	case errors.As(err, &iinv):
		return httpx.Errorf(400, "invalid", "%s", iinv.Msg)
	case errors.As(err, &dadm):
		if dadm.Code == "conflict" {
			return httpx.Errorf(409, "conflict", "%s", dadm.Msg)
		}
		return httpx.Errorf(400, "invalid", "%s", dadm.Msg)
	case errors.Is(err, discovery.ErrRetired):
		return httpx.Errorf(409, "connection_retired", "%s", err.Error())
	case errors.Is(err, identity.ErrDelegation):
		return httpx.Errorf(403, "delegation_refused", "%s", err.Error())
	case errors.Is(err, workflow.ErrBackpressure):
		return httpx.Errorf(429, "backpressure", "%s", err.Error())
	case errors.As(err, &nrep):
		return httpx.Errorf(409, "not_replayable", "%s", nrep.Msg)
	case db.IsForeignKeyViolation(err):
		return httpx.Errorf(400, "invalid", "referenced record does not exist")
	case errors.Is(err, blueprint.ErrState):
		return httpx.Errorf(409, "conflict", "%s", err.Error())
	}
	return err
}

func errCode(c int) string {
	if s, ok := map[int]string{400: "invalid", 403: "forbidden", 404: "not_found", 409: "conflict", 401: "unauthenticated", 413: "too_large", 424: "dependency_unavailable", 422: "not_remediable", 428: "confirmation_required", 429: "rate_limited", 502: "upstream_error"}[c]; ok {
		return s
	}
	return "error"
}

// worker authenticates execution-plane workers: with a workload client certificate
// (CAP-SEC-019) when one is presented, otherwise with the shared worker token if
// AETHER_WORKER_AUTH allows it. A certificate fixes the worker id; the header must match it.
func (s *Server) worker(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		wid := r.Header.Get("X-Aether-Worker-ID")
		if wid == "" || len(wid) > 128 {
			httpx.Fail(w, r, httpx.Errorf(400, "invalid_worker", "X-Aether-Worker-ID header required"))
			return
		}
		mode := s.Cfg.WorkerAuth
		if mode == "" {
			mode = "token"
		}
		if cert := clientCert(r); cert != nil && mode != "token" {
			id, err := s.Workload.Authenticate(r.Context(), cert)
			if err != nil {
				var refused *workload.Error
				if errors.As(err, &refused) {
					err = httpx.Errorf(401, "unauthenticated", "%v", err)
				}
				httpx.Fail(w, r, err)
				return
			}
			if id != wid {
				httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "the certificate belongs to worker %s", id))
				return
			}
			next(w, r.WithContext(context.WithValue(r.Context(), certWorkerKey{}, id)))
			return
		}
		tok := bearer(r)
		if mode == "mtls" || tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.Cfg.WorkerToken)) != 1 {
			httpx.Fail(w, r, httpx.ErrUnauthenticated)
			return
		}
		httpx.CredentialAccepted(r.Context())
		next(w, r)
	}
}

// clientCert returns the TLS client certificate the server verified against the workload CA.
func clientCert(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return nil
	}
	return r.TLS.VerifiedChains[0][0]
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	httpx.JSON(w, 200, map[string]any{"status": "ok"})
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.DB.Pool.Ping(ctx); err != nil {
		httpx.JSON(w, 503, map[string]any{"status": "unavailable", "database": "unreachable"})
		return
	}
	out := map[string]any{"status": "ready", "database": "ok"}
	if s.SchedulerLeader != nil {
		out["scheduler_leader"] = s.SchedulerLeader()
	}
	httpx.JSON(w, 200, out)
}

func (s *Server) meta(w http.ResponseWriter, _ *http.Request) {
	httpx.JSON(w, 200, map[string]any{"product": "AETHERION", "version": Version, "cell_id": s.Cfg.CellID,
		"ai_enabled": s.Cfg.AIEnabled, "started_at": s.StartedAt, "api_version": "v1", "stage": "pre-alpha"})
}

// cryptoInfo reports the cryptography in use (CAP-SEC-031): the TLS key exchange policy, what
// this very connection negotiated, and the signature algorithms. Public, like meta: it names
// algorithms, never keys.
func (s *Server) cryptoInfo(w http.ResponseWriter, r *http.Request) {
	served := map[string]any{"terminated_by_aetherd": s.TLSPQC != ""}
	if s.TLSPQC != "" {
		var groups []string
		for _, g := range pqc.Groups(s.TLSPQC) {
			groups = append(groups, pqc.GroupName(g))
		}
		served["post_quantum_mode"], served["groups"] = s.TLSPQC, groups
	}
	conn := pqc.Describe(r.TLS)
	if r.TLS == nil {
		conn["note"] = "this request reached aetherd without TLS (plain HTTP or a proxy that terminates TLS); check the proxy's key exchange"
	}
	httpx.JSON(w, 200, map[string]any{"tls": served, "connection": conn,
		"signatures": map[string]any{
			"attestations": []string{pqc.AlgEd25519, pqc.AlgMLDSA65},
			"blueprints":   []string{pqc.AlgEd25519},
			"note":         "attestations carry an Ed25519 and an ML-DSA-65 signature; either verifies, and policies can require ML-DSA-65",
		}})
}

// web serves the SPA from WebDir with index.html fallback.
func (s *Server) web() http.Handler {
	dir := s.Cfg.WebDir
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index := filepath.Join(dir, "index.html")
		if _, err := os.Stat(index); err != nil {
			httpx.JSON(w, 200, map[string]any{"product": "AETHERION", "message": "Web console not built. Run `make web` or use the API at /api/v1."})
			return
		}
		clean := filepath.Clean("/" + r.URL.Path)
		if st, err := os.Stat(filepath.Join(dir, clean)); err == nil && !st.IsDir() {
			if strings.HasPrefix(clean, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			fs.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, index)
	})
}

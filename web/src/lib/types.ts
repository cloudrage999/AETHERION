// Types mirror the aetherd v1 JSON API. Keep them in sync with internal/api.

export type Role = "owner" | "admin" | "operator" | "developer" | "approver" | "viewer" | "auditor";

export interface Org { id: string; slug: string; name: string; cell_id: string; role: Role; created_at: string }
export interface User { id: string; email: string; display_name: string; platform_admin: boolean }
export interface Me { auth_kind: string; second_factor_missing?: string[]; orgs: Org[]; permissions: Record<string, string[]>; extra?: Record<string, { id: string; kind: "stand_in" | "emergency"; role: string; why: string; until: string }[]>; scopes: string[] | null; user: User }
export interface Meta { product: string; version: string; api_version: string; stage: string; cell_id: string; ai_enabled: boolean; started_at: string }
export interface LoginResponse { token: string; expires_in: number; orgs: Org[]; user: User }

export interface AuditRecord {
  seq: number; ts: string; actor: string; actor_kind: string; action: string; target: string;
  outcome: string; request_id: string; payload: Record<string, unknown>;
  payload_hash: string; prev_hash: string; entry_hash: string;
}
export interface AuditVerify { valid: boolean; entries: number; head_seq: number; head_hash: string; broken_at?: number; reason?: string }

export interface Summary {
  totals: {
    entities: number; relationships: number; connections: number; projects: number;
    changes_awaiting_approval: number; changes_in_flight: number; changes_succeeded: number; changes_unsuccessful: number;
  };
  entity_types: { type: string; count: number }[];
  relationship_methods: { method: string; count: number; avg_confidence: number }[];
  freshness: { newest_discovery?: string | null; oldest_discovery?: string | null };
  recent_audit: AuditRecord[];
  recent_changes: Change[];
}

export interface ParamSpec { name: string; type: string; required: boolean; description: string; enum?: string[]; default?: unknown }
export interface Operation {
  name: string; title: string; description: string; support: string; destructive: boolean;
  base_risk: string; idempotent: boolean; plan_exact: boolean; rollback: string; params: ParamSpec[];
}
export interface Provider {
  name: string; display_name: string; category: string; version: string; contract_version: string;
  publisher: string; license: string; simulated: boolean; tested_versions: string[]; discover: string;
  operations: Operation[]; config: ParamSpec[]; secret_hint: string; limitations: string[]; catalog_ids: string[];
}

export interface Connection {
  id: string; provider: string; name: string; config: Record<string, unknown>; has_secret: boolean;
  management_mode: string; tier?: "unspecified" | "production" | "non_production"; status: string; last_discovery_at?: string | null; last_error?: string | null;
  created_by: string; created_at: string; simulated: boolean; entity_count: number;
  discover_every_minutes: number; next_discovery_at?: string | null; warnings: string[] | null;
}
export interface AttentionItem { id: string; title: string; detail: string; since: string; link: string }
export interface AttentionGroup { source: string; kind: "decide" | "waiting" | "fix"; label: string; total: number; items: AttentionItem[] }
export interface Attention { decide: number; waiting: number; fix: number; groups: AttentionGroup[] }
export interface ChangeFreeze {
  id: string; name: string; reason: string; environments: string[]; starts_at: string; ends_at: string; created_by: string; created_at: string;
  ended_at?: string; ended_by?: string; end_reason?: string; state: "scheduled" | "active" | "over" | "ended";
}

export interface Entity {
  id: string; connection_id?: string; type: string; name: string; provider: string; provider_ref: string;
  owner_ref: string; management_mode: string; lifecycle_state: string; observed_state: Record<string, unknown>;
  attrs: Record<string, unknown>; classification: string; simulated: boolean; version: number;
  first_seen: string; last_seen: string; missing_since?: string | null; desired_state?: Record<string, unknown> | null;
  classification_source?: string;
}
export interface Edge {
  id: string; src_id: string; dst_id: string; type: string; confidence: number; discovery_method: string;
  source: string; valid_from: string; last_seen: string; direction: "in" | "out";
  other_id: string; other_name: string; other_type: string;
}
export interface EntityDetail { entity: Entity; edges: Edge[] }
export interface HistoryEntry { version: number; valid_from: string; valid_to?: string; snapshot: Record<string, unknown>; source: string }

export interface GraphNode { id: string; type: string; name: string; provider: string; lifecycle_state: string; simulated: boolean }
export interface GraphEdge { id: string; src: string; dst: string; type: string; confidence: number; method: string }
export interface Graph { nodes: GraphNode[]; edges: GraphEdge[]; truncated: boolean }

export interface ImpactNode { id: string; name: string; type: string; depth: number; confidence: number; via: string; methods: string[] | null; simulated: boolean }
export interface Impact {
  level: string; target: ImpactNode; max_depth: number; impacted: ImpactNode[]; summary: Record<string, number>;
  evidence: string[]; assumptions: string[]; unknowns: string[] | null; low_confidence: number;
  freshness: { newest_observation?: string; oldest_observation?: string; max_age_seconds?: number };
  computed_at: string;
}

export type ChangeStatus =
  | "planning" | "policy_denied" | "awaiting_approval" | "approved" | "executing" | "executed" | "verifying"
  | "succeeded" | "verification_failed" | "inconclusive" | "failed" | "rejected" | "cancelled" | "partially_applied";

export interface PolicyReason { rule: string; effect: string; message: string }
export interface Policy { effect: string; engine: string; reasons: PolicyReason[]; min_approvals: number; policy_version: string; required_roles?: string[] }
export interface Risk { level: string; factors: { factor: string; detail: string; effect: number }[]; output_level: string; rules_version: string }
export interface Plan {
  noop: boolean; exact: boolean; facts: Record<string, unknown>; target_ref: string; statements: string[];
  changes: { type: string; action: string; detail: string; provider_ref: string }[]; warnings?: string[];
}
export interface Verification { outcome: string; checks: { name: string; detail: string; passed: boolean }[]; verified_at?: string; apply_output?: string[]; error?: string }
export interface Change {
  id: string; project_id?: string; connection_id: string; connection_name: string; provider: string; simulated: boolean;
  title: string; operation: string; params: Record<string, unknown>; environment: string; target_entity_id?: string;
  status: ChangeStatus; risk_level?: string; risk?: Risk; plan?: Plan; impact?: Impact; intelligence?: Intelligence; policy?: Policy;
  verification?: Verification; outcome?: string; requested_by: string; requester_email: string;
  run_id?: string; evidence_id?: string; created_at: string; updated_at: string;
  origin?: "user" | "environment_apply" | "environment_teardown" | "drift_remediation" | "undo"; environment_id?: string; undoes?: string;
  timeline?: { from: string; to: string; actor: string; note: string; at: string }[];
  approvals?: { decided_by: string; email: string; decision: string; comment: string; decided_at: string; plan_digest?: string; invalidated_at?: string; on_behalf_of?: string }[];
  scheduled_for?: string;
  plan_digest?: string; plan_expires_at?: string; replans: number;
  execution: "not_started" | "not_executed" | "running" | "reported" | "failed" | "unknown";
}

export interface ChangeUndo {
  available: boolean; reason?: string; by_hand?: string; operation?: string; title?: string; params?: Record<string, unknown>;
  destructive: boolean; change_id?: string; later?: { id: string; title: string; status: string }[];
}

export interface Run {
  id: string; kind: string; definition_version: number; subject: string; status: string; correlation_id: string;
  started_by: string; created_at: string; finished_at?: string; error?: string;
  jobs?: Job[]; saga?: SagaStep[];
}
export interface SagaStep { seq: number; name: string; compensable: boolean; compensation_kind?: string; status: string; compensation_job?: string; created_at: string; compensated_at?: string }
export interface DeadLetter extends Job {
  run_kind: string; run_subject: string; replayable: boolean; replayed_at?: string; replayed_by?: string; replay_reason?: string; replay_job_id?: string;
}
export interface LedgerVerification { valid: boolean; entries: number; unchained: number; head_seq: number; head_hash: string; broken_at_seq?: number; problem?: string }
export interface Job {
  id: string; pool: string; kind: string; status: string; attempt?: number; max_attempts?: number;
  input: unknown; result?: unknown; error?: string; error_class?: string; created_at?: string; finished_at?: string;
  lease_owner?: string; [k: string]: unknown;
}

export interface EvidenceRecord { id: string; subject: string; kind: string; blob_sha256: string; size_bytes: number; summary: Record<string, unknown>; created_at: string }
export interface EvidenceItem { name: string; sha256: string; body: unknown }
export interface EvidenceBundle { format: string; subject: string; kind: string; created_at: string; items: EvidenceItem[]; summary?: Record<string, unknown> }
export interface EvidenceDetail { bundle: EvidenceBundle; record: EvidenceRecord; integrity: { valid: boolean; blob_sha256_verified: boolean; items_failed: string[] } }

export interface Capability {
  id: string; title: string; mode: string; phase: number; status: string; security: string; airgap: string;
  providers?: string[]; depends_on?: string[]; acceptance?: string[]; evidence?: string[]; notes?: string; reason?: string;
  verification?: { level: string; systems?: string[] };
}
export interface Domain { code: string; name: string; source: string; capabilities: Capability[] }
export interface Catalog { stats: { total: number; by_status: Record<string, number>; by_phase: Record<string, number>; by_mode: Record<string, number>; by_verification: Record<string, number> }; domains: Domain[] }

export interface Project { id: string; slug: string; name: string; description: string; owner_ref: string; created_at: string }
export interface Member { user_id: string; email: string; display_name: string; role: Role; created_at: string }
export interface Token { id: string; name: string; prefix?: string; scopes: string[]; created_at: string; expires_at?: string | null; last_used_at?: string | null; revoked_at?: string | null }

export interface Page<T> { items: T[]; total?: number; limit?: number; offset?: number }
export interface AetherEvent { id: string; type: string; correlation_id: string; occurred_at: string; payload: Record<string, unknown> }

export interface BlueprintInput { name: string; type: string; required?: boolean; default?: unknown; enum?: string[]; pattern?: string; description?: string }
export interface BlueprintResource {
  id: string; title?: string; binding: string; operation: string; params?: Record<string, unknown>; depends_on?: string[];
  teardown?: { operation: string; params?: Record<string, unknown> };
}
export interface BlueprintSpec {
  apiVersion: string; kind: string;
  metadata: { name: string; version: string; title?: string; description?: string; owner?: string; tags?: string[] };
  inputs?: BlueprintInput[];
  constraints: { environment_types?: string[]; max_ttl_hours?: number; require_ttl?: boolean };
  bindings: { name: string; provider: string; description?: string }[];
  resources: BlueprintResource[];
}
export interface Blueprint {
  id: string; name: string; version: string; title: string; description: string; spec?: BlueprintSpec; digest: string;
  status: "draft" | "published" | "retired"; signature?: string; key_id?: string; published_at?: string; retired_reason?: string;
  resources: number; order?: string[]; created_at: string; updated_at: string;
}
export interface BlueprintProblem { path: string; message: string }
export interface BlueprintValidation { valid: boolean; problems: BlueprintProblem[]; digest?: string; order?: string[]; spec?: BlueprintSpec }
export interface BlueprintVerification { valid: boolean; digest: string; computed_digest: string; key_id?: string; algorithm?: string; problems?: string[] }
export interface SigningKey { key_id: string; algorithm: string; public_key: string; created_at: string; revoked_at?: string }

export type EnvironmentStatus = "provisioning" | "ready" | "failed" | "upgrading" | "tearing_down" | "torn_down" | "teardown_failed";
export interface EnvironmentResource {
  resource_id: string; position: number; title: string; binding: string; connection_id: string; connection_name: string;
  provider: string; simulated: boolean; operation: string; params: Record<string, unknown>; depends_on: string[];
  teardown_operation?: string; teardown_params?: Record<string, unknown>;
  status: "pending" | "applying" | "applied" | "failed" | "skipped" | "tearing_down" | "torn_down" | "teardown_failed" | "retained" | "superseded";
  retire?: boolean; change_id?: string; change_status?: ChangeStatus; teardown_change_id?: string; teardown_change_status?: ChangeStatus;
}
export interface Environment {
  id: string; project_id?: string; name: string; type: string; blueprint_id: string; blueprint_name: string; blueprint_version: string;
  blueprint_digest: string; inputs: Record<string, unknown>; bindings: Record<string, string>; status: EnvironmentStatus; owner: string;
  expires_at?: string; teardown_reason?: string; promoted_from?: string; ready_at?: string; revision: number; purpose: "standard" | "blueprint_test"; error?: string; evidence_id?: string; created_by: string; created_at: string; updated_at: string;
  progress: { total: number; applied: number; done: number }; resources?: EnvironmentResource[];
}

export type PlanAction = "unchanged" | "add" | "update" | "replace" | "remove" | "retain" | "adopt";
export interface PlanStep { resource: string; action: PlanAction; detail?: string; from?: Record<string, unknown>; to?: Record<string, unknown> }
export interface UpgradePlan {
  kind: "upgrade" | "rollback"; from_version: string; to_version: string; to_blueprint_id: string; to_digest: string; revision: number;
  changes: number; inputs: Record<string, unknown>; bindings: Record<string, string>; steps: PlanStep[];
}
export interface UpgradeResponse { plan: UpgradePlan; environment: Environment; dry_run: boolean }
export interface EnvironmentRevision {
  revision: number; kind: "install" | "upgrade" | "rollback"; blueprint_id: string; blueprint_version: string; blueprint_digest: string;
  inputs: Record<string, unknown>; bindings: Record<string, string>; plan: PlanStep[]; status: "in_progress" | "succeeded" | "failed";
  reason: string; created_at: string; finished_at?: string;
}
export interface ResourceRights { ip: string; data: string; infrastructure: string; notes?: string }
export interface ResourceAllocation {
  id: string; resource_id: string; resource_name: string; project_id: string; project_slug: string; purpose: string;
  status: "requested" | "active" | "expired" | "rejected" | "reclaiming" | "reclaimed"; requested_by?: string; decided_by?: string; decision_note?: string;
  expires_at?: string; live_environments: number; created_at: string; decided_at?: string; ended_at?: string;
}
export interface ResourceUsage {
  window_days: number; changes: number; succeeded: number; failed: number; success_rate?: number; environments_total: number;
  by_project: { project_id: string; project_slug: string; changes: number; live_environments: number }[];
}
export interface ManagedResource {
  id: string; connection_id: string; connection_name: string; provider: string; tier: string; name: string; kind: string;
  owner_party: string; owner_contact: string; description: string; rights: ResourceRights; max_allocations?: number;
  status: "available" | "reclaiming" | "retired"; retired_reason?: string; availability: "available" | "unhealthy" | "fully_allocated" | "reclaiming" | "retired";
  active_allocations: number; pending_allocations: number; live_environments: number; created_at: string;
  allocations?: ResourceAllocation[]; usage?: ResourceUsage;
}
export interface BlueprintTest {
  id: string; blueprint_id: string; environment_id?: string; environment_name?: string; status: "running" | "passed" | "failed";
  stage: "installing" | "tearing_down" | "done"; applied?: boolean; torn_down?: boolean; error?: string; created_at: string; finished_at?: string;
}
export interface EnvironmentQuota {
  id: string; env_type?: string; max_environments?: number; max_per_owner?: number; max_resources?: number; max_ttl_hours?: number;
  description: string; created_at: string; usage: { environments: number; resources: number };
}
export interface PromotionRule { id: string; from_type: string; to_type: string; min_ready_minutes: number; require_same_inputs: boolean; description: string; created_at: string }
export interface Orphan {
  kind: "retained" | "teardown_failed" | "still_observed" | "expired"; environment_id: string; environment_name: string; environment_type: string;
  environment_status: string; resource_id?: string; operation?: string; connection_name?: string; entity_id?: string; entity_name?: string; observed_at?: string; detail: string;
}

export type Classification = "public" | "internal" | "confidential" | "restricted";
export interface EntityLocation { region: string; zone: string; residency: string }
export interface Governance {
  owner_ref: string; management_mode: string; classification: Classification; classification_source: "observed" | "governed";
  location: EntityLocation; governed_at?: string; governed_by?: string;
}
export interface DriftField { key: string; desired: unknown; observed: unknown }
export interface DriftProposal {
  entity_id: string; name: string; type: string; fields: DriftField[]; automatable: boolean; connection_id?: string;
  operation?: string; params?: Record<string, unknown>; destructive: boolean; reason: string;
}
export interface ConnectionHealth {
  id: string; name: string; provider: string; status: string; last_discovery_at?: string; age_seconds: number;
  stale: boolean; entities: number; last_error?: string;
}
export interface GraphHealth {
  level: string; score: number; connections: ConnectionHealth[];
  coverage: { entities: number; live: number; with_owner: number; with_project: number; governed: number; with_desired: number;
    relationships: number; avg_confidence: number; low_confidence: number; orphans: number; owner_pct: number; project_pct: number; classified_pct: number };
  freshness: { newest_observation?: string; oldest_observation?: string; max_age_seconds: number };
  evidence: string[]; assumptions: string[]; unknowns: { question: string; resolved_by: string }[];
}
export interface RetentionPolicy { id: string; classification: Classification; history_days: number; description: string; last_applied_at?: string; last_pruned: number }
export interface EntityType { type: string; title: string; category: string; description: string; schema: Record<string, unknown> }

export interface ProjectDetail extends Project { kind?: "project" | "product"; access?: "open" | "members"; archived_at?: string | null }
export interface ProjectMember { user_id: string; email: string; role: "lead" | "contributor" | "viewer"; added_by: string; created_at: string }
export interface OrgSettings { allowed_providers: string[]; max_token_ttl_days: number; default_environment_ttl_hours: number; require_project_for_changes: boolean; require_second_factor: boolean }
export interface ServiceAccount { id: string; name: string; description: string; role: string; owner_email?: string | null; created_at: string; disabled_at?: string | null; tokens?: Token[] }
export interface LoginSession { id: string; created_at: string; expires_at: string; last_seen_at?: string | null; revoked_at?: string | null; revoke_reason?: string | null; user_agent?: string | null; ip?: string | null; current: boolean }
export interface AppNotification { id: string; kind: string; title: string; body: string; link: string; created_at: string; read_at?: string | null }
export interface ActivityItem { seq: number; at: string; actor: string; action: string; target: string; outcome: string }
export interface AccessReviewItem { id: string; subject_kind: "member" | "api_token" | "service_account"; subject_id: string; user_id?: string | null; label: string; access: string; last_used_at?: string | null; decision?: "keep" | "revoke" | null; decided_by?: string | null; note: string; applied: boolean }
export interface AccessReview { id: string; name: string; status: "open" | "completed"; created_by: string; created_at: string; due_at?: string | null; completed_at?: string | null; evidence_id?: string | null; total: number; decided: number; revoke: number; items?: AccessReviewItem[] }

export interface CostRow { key: string; currency: string; actual: number; estimate: number; actual_records: number; estimate_records: number; low_confidence_actual: number; sources: string[] }
export interface CostReport { group_by: string; from: string; to: string; items: CostRow[]; totals: Record<string, { actual: number; estimate: number }>; note: string }
export interface Budget { id: string; name: string; scope_kind: string; scope_id: string; scope_label: string; parent_id?: string | null; amount: number; currency: string; period: string; thresholds: number[]; enforce: boolean; spent: number; forecast: number; percent_used: number; allocated_to_children: number; status: "ok" | "warning" | "over"; period_start: string; period_end: string }
export interface BudgetAlert { budget_id: string; budget: string; threshold: number; spent: number; amount: number; currency: string; period_key: string; fired_at: string }
export interface CostFinding { kind: string; subject: string; label: string; monthly: number; currency: string; basis: "actual" | "estimate" | "declared"; detail: Record<string, unknown> }
export interface CostRecommendation { id: string; kind: string; subject: string; title: string; evidence: Record<string, unknown>; impact_monthly: number; currency: string; risk: "low" | "medium" | "high"; change_cost: "low" | "medium" | "high"; rollback: string; action: Record<string, string>; status: string; decision_note?: string | null; created_at: string }
export interface CostImport { id: string; source: string; kind: string; format: string; accepted: number; updated: number; rejected: number; imported_by: string; created_at: string }
export interface CostRate { id: string; provider: string; operation: string; monthly: number; currency: string; source: string; updated_at: string }

export interface BackupPolicy {
  id: string; name: string; connection_id: string; connection: string; schemas: string[]; interval_hours: number; retention_days: number; keep_last: number;
  verify: boolean; rpo_minutes?: number; rto_minutes?: number; enabled: boolean; created_by: string; created_at: string; last_run_at?: string; next_run_at: string;
}
export interface BackupTable { schema: string; name: string; rows: number; sha256: string; columns: string[] }
export interface BackupManifest {
  format_version: number; engine: string; server_version: string; database: string; consistency: string; consistency_note: string; snapshot_at: string;
  schemas: string[]; tables: BackupTable[]; objects: Record<string, number>; dependencies: { extensions: string[]; external_schemas: string[]; min_server_version: string }; limitations: string[];
}
export interface TableCheck { schema: string; table: string; restored_as: string; expected_rows: number; actual_rows: number; match: boolean; problem?: string }
export interface RestoreRun {
  id: string; backup_id: string; connection_id: string; purpose: "test" | "restore"; schema_map: Record<string, string>; status: string;
  comparison?: { ok: boolean; matched: number; mismatched: number; tables: TableCheck[] }; duration_ms?: number; reason: string; requested_by: string;
  error?: string; started_at: string; finished_at?: string; evidence_id?: string;
}
export interface Backup {
  id: string; policy_id?: string; policy?: string; connection_id: string; connection: string; schemas: string[]; trigger: string; retention_days: number; verify: boolean;
  status: string; consistency?: string; manifest?: BackupManifest; size_bytes?: number; sha256?: string; encryption: string; key_id: string; error?: string;
  requested_by: string; started_at: string; completed_at?: string; verified_at?: string; expires_at?: string; evidence_id?: string; restores?: RestoreRun[];
}
export interface BackupPolicyReport {
  policy_id: string; name: string; connection: string; enabled: boolean; rpo_target_minutes?: number; rto_target_minutes?: number;
  last_good_backup_at?: string; last_verified_backup_at?: string; current_rpo_exposure_minutes?: number; rpo_met?: boolean; last_restore_test_ms?: number; rto_met?: boolean;
  backups_30d: number; failed_30d: number; verified_30d: number; verification_failed_30d: number; status: string; notes: string[];
}
export interface BackupCoverage {
  connection_id: string; connection: string; provider: string; enabled_policies: number; last_verified_at?: string; status: string;
  backup_support?: { support: string; method: string; consistency: string; scope: string; encryption: string; limitations: string[]; docs: string };
}

export interface ColumnCompat { column: string; source_type?: string; target_type?: string; compat: string; note?: string }
export interface TableAssessment { table: string; rows: number; size_bytes: number; key?: string; chunked: boolean; target_exists: boolean; target_rows: number; columns: ColumnCompat[]; depends_on: string[]; blockers: string[]; warnings: string[] }
export interface TableDiff { table: string; columns: string[]; indexes_only_in_source: string[]; indexes_only_in_target: string[]; checks_only_in_source: string[]; checks_only_in_target: string[]; foreign_key_differences: string[]; primary_key_difference?: string }
export interface MigrationAssessment {
  tables: TableAssessment[]; compare: { only_in_source: string[]; only_in_target: string[]; tables: TableDiff[]; identical: boolean };
  dependency_levels: string[][]; blockers: string[]; warnings: string[]; total_rows: number; total_size_bytes: number;
}
export interface Migration {
  id: string; name: string; source_connection: string; target_connection: string; source_schema: string; target_schema: string; mode: string; status: string;
  chunk_rows: number; max_parallel: number; rows_per_second: number; assessment?: MigrationAssessment; assessed_at?: string; assess_error?: string; created_at: string; cutover_at?: string; evidence_id?: string;
}
export interface MigrationColumnMap { source?: string; target: string; transform?: string }
export interface MigrationMapping { version: number; spec: { tables: { source: string; target: string; key?: string; columns: MigrationColumnMap[] }[] }; digest: string; warnings: string[]; created_by: string; created_at: string; approved_by?: string; approved_at?: string }
export interface MigrationWave { id: string; position: number; name: string; tables: string[]; owner_id?: string; window_start?: string; window_end?: string; acceptance: { max_rejected: number; max_minutes?: number }; status: string }
export interface MigrationChunk { id: string; table: string; seq: number; level: number; lo?: number; hi?: number; status: string; attempts: number; rows?: number; rejected?: number; target_sha256?: string; accepted_sha256?: string; throttled_ms?: number; error?: string }
export interface MigrationRun {
  id: string; wave_id?: string; kind: string; mapping_version: number; status: string; parallel: number; sample: number; accepted?: boolean; started_by: string; started_at: string; finished_at?: string; evidence_id?: string; error?: string;
  summary?: { totals?: { chunks: number; rows: number; rejected: number; retries: number; duration_ms: number; rows_per_second: number }; reasons?: string[] };
  adjustments: { from: number; to: number; chunk_ms: number }[]; chunks?: MigrationChunk[];
  validation?: { table: string; source_rows: number; target_rows: number; expected_rows: number; sampled: number; sample_mismatches: string[]; ok: boolean; notes: string[] }[];
}
export interface MigrationApproval { id: string; kind: string; run_id?: string; status: string; reason: string; requested_by: string; decided_by?: string; decided_at?: string; note?: string; created_at: string; environment: string; no_backup_reason?: string }
export interface MigrationReject { id: string; table: string; key: string; reason: string; row: string; status: string; created_at: string }

export interface IntelFinding { severity: "info" | "low" | "medium" | "high"; code: string; message: string }
export interface IntelSection { level: string; summary: string; findings: IntelFinding[]; evidence: string[]; assumptions: string[]; unknowns: { question: string; resolved_by: string }[] }
export interface Intelligence {
  rules_version: string; computed_at: string; compatibility: IntelSection; security: IntelSection;
  cost: IntelSection & { currency?: string; monthly_current?: number; monthly_delta?: number; capacity_change?: string };
  downtime: IntelSection & { expected: string; min_seconds?: number; max_seconds?: number; historical_samples: number; apply_p50_seconds?: number; apply_p90_seconds?: number };
  recovery: IntelSection & { feasibility: string; rollback: string; latest_backup_at?: string };
}

// Package canonical presents every object AETHERION knows as an entity of the canonical
// resource model (CAP-RES-013): the platform's own records (organizations, projects,
// releases, incidents, evidence, …) and the resources discovered through providers
// (hosts, clusters, databases, topics, …), each with a canonical id, a kind from one fixed
// list, where it comes from and when it was last true.
//
// Nothing is copied: each kind reads its sources when asked. A kind whose sources hold
// nothing yet reports zero; a kind's sources are listed, so it is visible what would populate
// it (for example GPU Resource counts Kubernetes nodes that advertise GPUs).
package canonical

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Source is one place a kind's entities come from.
type Source struct {
	Name string `json:"name"`
	// Inventory types (exact, or a prefix ending in "."), for discovered resources.
	Types []string `json:"inventory_types,omitempty"`
	// Where narrows inventory entities (SQL on table entities e).
	Where string `json:"-"`
	// Query returns id, name, at for platform records; it runs in the tenant's transaction.
	Query string `json:"-"`
	Table string `json:"table,omitempty"`
}

// Kind is a canonical entity kind.
type Kind struct {
	Kind        string   `json:"kind"`
	Description string   `json:"description"`
	Sources     []Source `json:"sources"`
}

// Item is one canonical entity.
type Item struct {
	CanonicalID string    `json:"canonical_id"`
	Kind        string    `json:"kind"`
	Name        string    `json:"name"`
	Source      string    `json:"source"`
	SourceID    string    `json:"source_id"`
	At          time.Time `json:"at"`
}

func rec(name, table, query string) Source {
	return Source{Name: name, Table: table, Query: query}
}

func inv(name string, where string, types ...string) Source {
	return Source{Name: name, Types: types, Where: where}
}

// Kinds is the canonical model: the entities of the product specification's resource model
// plus AI Model, GPU Resource, Dataset and Contract Reference.
var Kinds = []Kind{
	{"Organization", "An organization using AETHERION.", []Source{rec("organization", "organizations", `SELECT id::text, name, created_at FROM organizations WHERE id::text = current_setting('app.tenant_id', true)`)}},
	{"Tenant", "The isolation boundary of an organization: its data, keys and cell placement.", []Source{rec("cell placement", "cell_placements", `SELECT tenant_id::text, cell_id, placed_at FROM cell_placements WHERE tenant_id::text = current_setting('app.tenant_id', true)`)}},
	{"Team", "A group of people, provisioned from an identity provider.", []Source{rec("SCIM group", "scim_groups", `SELECT id::text, display_name, created_at FROM scim_groups`)}},
	{"User", "A person with access to the organization.", []Source{rec("member", "memberships", `SELECT u.id::text, u.email, m.created_at FROM memberships m JOIN users u ON u.id=m.user_id`)}},
	{"Agent", "An AI agent with its own identity, scopes and limits.", []Source{rec("AI agent", "ai_agents", `SELECT id::text, name, created_at FROM ai_agents`)}},
	{"Project", "A unit of ownership for environments, changes and costs.", []Source{rec("project", "projects", `SELECT id::text, slug, created_at FROM projects`)}},
	{"Product", "A product taken from idea to architecture.", []Source{rec("product idea", "product_ideas", `SELECT id::text, name, created_at FROM product_ideas`)}},
	{"Service", "An operated service with owners and SLOs.", []Source{rec("operations service", "ops_services", `SELECT id::text, name, created_at FROM ops_services`)}},
	{"Repository", "A source repository.", []Source{inv("discovered repository", "", "git.repository"), rec("pipeline repository", "dl_pipelines", `SELECT id::text, repo, created_at FROM dl_pipelines WHERE repo <> ''`)}},
	{"Branch", "A branch built or previewed.", []Source{rec("preview branch", "dl_previews", `SELECT id::text, branch, created_at FROM dl_previews WHERE branch <> ''`),
		rec("built ref", "dl_runs", `SELECT DISTINCT ON (pipeline_id, ref) id::text, ref, COALESCE(started_at, updated_at) FROM dl_runs WHERE ref <> '' ORDER BY pipeline_id, ref, updated_at DESC`)}},
	{"Commit", "A commit linked to work or built by a pipeline.", []Source{rec("work commit", "dp_commits", `SELECT id::text, repo||'@'||left(sha,12), created_at FROM dp_commits`),
		rec("built commit", "dl_runs", `SELECT id::text, left(commit_sha,12), COALESCE(started_at, updated_at) FROM dl_runs WHERE commit_sha <> ''`)}},
	{"PullRequest", "A pull or merge request with a preview environment or a linked work item.", []Source{rec("preview", "dl_previews", `SELECT id::text, '#'||number, created_at FROM dl_previews`),
		rec("work link", "pm_links", `SELECT id::text, ref, created_at FROM pm_links WHERE kind='pull_request'`)}},
	{"Task", "A work item.", []Source{rec("work item", "pm_items", `SELECT id::text, title, created_at FROM pm_items`), rec("operations task", "ops_tasks", `SELECT id::text, title, created_at FROM ops_tasks`)}},
	{"Pipeline", "A CI/CD pipeline.", []Source{rec("pipeline", "dl_pipelines", `SELECT id::text, name, created_at FROM dl_pipelines`), inv("discovered job", "", "jenkins.job")}},
	{"Build", "A pipeline run.", []Source{rec("pipeline run", "dl_runs", `SELECT id::text, '#'||number, COALESCE(started_at, updated_at) FROM dl_runs`)}},
	{"TestRun", "A test report from a pipeline run.", []Source{rec("test report", "dl_test_reports", `SELECT id::text, name, created_at FROM dl_test_reports`)}},
	{"Artifact", "A build output identified by digest.", []Source{rec("artifact", "sc_artifacts", `SELECT id::text, name, created_at FROM sc_artifacts`), inv("registry repository", "", "oci.repository")}},
	{"Release", "A versioned set of artifacts.", []Source{rec("release", "dl_releases", `SELECT id::text, version, created_at FROM dl_releases`)}},
	{"Deployment", "A release deployed to a stage, or a workload release.", []Source{rec("deployment", "dl_deployments", `SELECT id::text, stage, created_at FROM dl_deployments`), inv("Helm release", "", "helm.release")}},
	{"Environment", "An environment installed from a blueprint.", []Source{rec("environment", "environments", `SELECT id::text, name, created_at FROM environments`)}},
	{"ProviderAccount", "A connection to a provider with its credentials reference.", []Source{rec("connection", "connections", `SELECT id::text, name, created_at FROM connections`)}},
	{"Region", "A region resources are placed in.", []Source{rec("entity region", "entities", `SELECT min(id::text), region, max(last_seen) FROM entities WHERE region IS NOT NULL AND region <> '' GROUP BY region`)}},
	{"Network", "A network.", []Source{inv("network", "", "docker.network", "nftables.table", "k8s.networkpolicy")}},
	{"Subnet", "An address range of a network.", []Source{rec("network subnet", "entities", `SELECT e.id::text||'#'||s.v, s.v, e.last_seen FROM entities e, jsonb_array_elements_text(CASE WHEN jsonb_typeof(e.attrs->'subnets')='array' THEN e.attrs->'subnets' ELSE '[]' END) AS s(v)
		WHERE e.type='docker.network' AND e.lifecycle_state <> 'deleted'`)}},
	{"Host", "A machine reached by a provider.", []Source{inv("host", "", "host", "ansible.host", "nagios.host", "zabbix.host", "redfish.system", "ipmi.chassis", "k8s.node")}},
	{"VM", "A virtual machine.", []Source{inv("virtual host", "e.attrs->>'machine_kind' = 'virtual_machine'", "host")}},
	{"Cluster", "A cluster of machines or brokers.", []Source{inv("cluster", "", "k8s.cluster", "kafka.cluster", "rabbitmq.cluster", "pulsar.instance")}},
	{"Namespace", "A namespace in a cluster or broker.", []Source{inv("namespace", "", "k8s.namespace", "pulsar.namespace", "rabbitmq.vhost")}},
	{"Workload", "Something that runs: a deployment, container or service process.", []Source{inv("workload", "", "k8s.deployment", "k8s.statefulset", "k8s.daemonset", "k8s.cronjob", "docker.container")}},
	{"Database", "A database.", []Source{inv("database", "", "postgres.database", "mysql.database", "mongodb.database", "mssql.database", "clickhouse.database")}},
	{"Schema", "A schema inside a database.", []Source{inv("schema", "", "postgres.schema")}},
	{"Table", "A table or collection.", []Source{inv("table", "", "postgres.table", "mysql.table", "mssql.table", "clickhouse.table", "mongodb.collection")}},
	{"Cache", "A cache.", []Source{inv("cache", "", "cache.keyspace")}},
	{"Topic", "A message topic.", []Source{inv("topic", "", "kafka.topic", "pulsar.topic")}},
	{"Queue", "A message queue.", []Source{inv("queue", "", "rabbitmq.queue")}},
	{"API", "An API with versioned contracts.", []Source{rec("API", "dp_apis", `SELECT id::text, name, created_at FROM dp_apis`)}},
	{"Certificate", "A TLS certificate.", []Source{inv("certificate", "", "tls.certificate")}},
	{"SecretReference", "A reference to a stored secret (never its value).", []Source{rec("secret", "secrets", `SELECT id::text, name, created_at FROM secrets`)}},
	{"Dashboard", "A dashboard.", []Source{inv("dashboard", "", "grafana.dashboard")}},
	{"Alert", "An alert or alerting rule.", []Source{rec("alert", "alerts", `SELECT id::text, title, first_at FROM alerts`), inv("observed alert", "", "alertmanager.alert", "prometheus.rule_group")}},
	{"Incident", "An incident.", []Source{rec("incident", "incidents", `SELECT id::text, title, started_at FROM incidents`)}},
	{"Backup", "A backup.", []Source{rec("backup", "backups", `SELECT id::text, COALESCE(status,'')||' '||id::text, started_at FROM backups`), inv("observed backup", "", "pgbackrest.backup", "restic.snapshot")}},
	{"Migration", "A data, DNS, registry or other migration.", []Source{rec("data migration", "migrations", `SELECT id::text, name, created_at FROM migrations`), rec("DNS migration", "dns_migrations", `SELECT id::text, name, created_at FROM dns_migrations`)}},
	{"Workspace", "A development workspace.", []Source{rec("workspace", "workspaces", `SELECT id::text, name, created_at FROM workspaces`)}},
	{"Blueprint", "A versioned blueprint.", []Source{rec("blueprint", "blueprints", `SELECT id::text, name||'@'||version, created_at FROM blueprints`)}},
	{"Workflow", "A workflow run.", []Source{rec("workflow run", "workflow_runs", `SELECT id::text, kind, created_at FROM workflow_runs`)}},
	{"Approval", "An approval decision.", []Source{rec("change approval", "approvals", `SELECT id::text, decision, decided_at FROM approvals`), rec("migration approval", "migration_approvals", `SELECT id::text, kind||' '||status, created_at FROM migration_approvals`)}},
	{"Policy", "A change policy.", []Source{rec("change policy", "change_policies", `SELECT id::text, name, created_at FROM change_policies`)}},
	{"Extension", "An installed extension.", []Source{rec("extension install", "ext_installs", `SELECT i.id::text, p.full_name, i.created_at FROM ext_installs i JOIN ext_packages p ON p.id=i.package_id`)}},
	{"License", "An installed platform license (platform-wide).", []Source{rec("platform license", "platform_licenses", `SELECT id::text, license_id, installed_at FROM platform_licenses WHERE removed_at IS NULL`)}},
	{"CostRecord", "A cost record.", []Source{rec("cost record", "cost_records", `SELECT id::text, source||' '||external_key, period_start FROM cost_records`)}},
	{"Evidence", "An evidence bundle.", []Source{rec("evidence", "evidence", `SELECT id::text, kind||' '||subject, created_at FROM evidence`)}},
	{"AIModel", "A model behind the AI gateway.", []Source{rec("AI model", "ai_models", `SELECT id::text, name||'@'||version, created_at FROM ai_models`)}},
	{"GPUResource", "GPU capacity: Kubernetes nodes advertising GPUs, and GPU offerings.", []Source{inv("GPU node", "COALESCE((e.attrs->>'gpus')::int, 0) > 0", "k8s.node"),
		rec("GPU offering", "brk_offerings", `SELECT id::text, name, created_at FROM brk_offerings WHERE category='gpu'`)}},
	{"Dataset", "A registered dataset.", []Source{rec("dataset", "datasets", `SELECT id::text, name, created_at FROM datasets`)}},
	{"ContractReference", "A contract, order or account reference recorded with resources.", []Source{rec("commitment reference", "resource_commitments", `SELECT id::text, reference, created_at FROM resource_commitments WHERE reference <> ''`),
		rec("order reference", "brk_requests", `SELECT id::text, COALESCE(NULLIF(po_number,''), NULLIF(external_reference,''), account_reference), updated_at FROM brk_requests WHERE COALESCE(po_number,'')||COALESCE(external_reference,'')||COALESCE(account_reference,'') <> ''`)}},
}

// Find returns a kind by name, case-insensitively.
func Find(kind string) (Kind, bool) {
	i := slices.IndexFunc(Kinds, func(k Kind) bool { return strings.EqualFold(k.Kind, kind) })
	if i < 0 {
		return Kind{}, false
	}
	return Kinds[i], true
}

func invQuery(s Source) (string, []any) {
	conds := []string{}
	args := []any{}
	for _, t := range s.Types {
		args = append(args, t)
		if strings.HasSuffix(t, ".") {
			conds = append(conds, fmt.Sprintf("e.type LIKE $%d || '%%'", len(args)))
		} else {
			conds = append(conds, fmt.Sprintf("e.type = $%d", len(args)))
		}
	}
	q := `SELECT e.id::text, e.name, e.last_seen FROM entities e WHERE e.lifecycle_state <> 'deleted' AND (` + strings.Join(conds, " OR ") + `)`
	if s.Where != "" {
		q += " AND (" + s.Where + ")"
	}
	return q, args
}

// Count counts a kind's entities per source.
func Count(ctx context.Context, tx pgx.Tx, k Kind) (map[string]int, int, error) {
	per := map[string]int{}
	total := 0
	for _, s := range k.Sources {
		q, args := s.Query, []any(nil)
		if q == "" {
			q, args = invQuery(s)
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM (`+q+`) x`, args...).Scan(&n); err != nil {
			return nil, 0, fmt.Errorf("%s/%s: %w", k.Kind, s.Name, err)
		}
		per[s.Name] += n
		total += n
	}
	return per, total, nil
}

// List lists a kind's entities, newest first, at most limit per source.
func List(ctx context.Context, tx pgx.Tx, k Kind, limit int) ([]Item, error) {
	out := []Item{}
	for _, s := range k.Sources {
		q, args := s.Query, []any(nil)
		if q == "" {
			q, args = invQuery(s)
		}
		rows, err := tx.Query(ctx, `SELECT * FROM (`+q+`) x(id, name, at) ORDER BY at DESC NULLS LAST LIMIT `+fmt.Sprint(limit), args...)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", k.Kind, s.Name, err)
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Item, error) {
			var it Item
			var at *time.Time
			var name *string
			if err := r.Scan(&it.SourceID, &name, &at); err != nil {
				return it, err
			}
			if name != nil {
				it.Name = *name
			}
			if at != nil {
				it.At = *at
			}
			it.Kind, it.Source = k.Kind, s.Name
			src := "entity"
			if s.Table != "" {
				src = s.Table
			}
			it.CanonicalID = "aeth:" + strings.ToLower(k.Kind) + ":" + src + ":" + it.SourceID
			return it, nil
		})
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
	}
	return out, nil
}

package environment

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Quota limits live environments for the whole organization (EnvType empty) or one environment
// type (CAP-ENV-011 quota). Nil limits are not enforced. Torn-down environments do not count.
type Quota struct {
	ID              string     `json:"id"`
	EnvType         string     `json:"env_type,omitempty"`
	MaxEnvironments *int       `json:"max_environments,omitempty"`
	MaxPerOwner     *int       `json:"max_per_owner,omitempty"`
	MaxResources    *int       `json:"max_resources,omitempty"`
	MaxTTLHours     *int       `json:"max_ttl_hours,omitempty"`
	Description     string     `json:"description"`
	CreatedAt       time.Time  `json:"created_at"`
	Usage           QuotaUsage `json:"usage"`
}

// QuotaUsage is current consumption within a quota's scope.
type QuotaUsage struct {
	Environments int `json:"environments"`
	Resources    int `json:"resources"`
}

// CreateQuota adds a quota; one per scope.
func (s *Service) CreateQuota(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, q Quota, requestID string) (*Quota, error) {
	if q.EnvType != "" && !slices.Contains(blueprint.EnvironmentTypes, q.EnvType) {
		return nil, invalid("env_type must be empty (all types) or one of %s", strings.Join(blueprint.EnvironmentTypes, ", "))
	}
	if q.MaxEnvironments == nil && q.MaxPerOwner == nil && q.MaxResources == nil && q.MaxTTLHours == nil {
		return nil, invalid("set at least one limit")
	}
	for name, v := range map[string]*int{"max_environments": q.MaxEnvironments, "max_per_owner": q.MaxPerOwner, "max_resources": q.MaxResources} {
		if v != nil && (*v < 0 || *v > 1_000_000) {
			return nil, invalid("%s must be between 0 and 1000000", name)
		}
	}
	if q.MaxTTLHours != nil && (*q.MaxTTLHours < 1 || *q.MaxTTLHours > 24*365) {
		return nil, invalid("max_ttl_hours must be between 1 and 8760")
	}
	if len(q.Description) > 500 {
		return nil, invalid("description too long")
	}
	var envType *string
	if q.EnvType != "" {
		envType = &q.EnvType
	}
	q.ID = ids.New()
	if err := tx.QueryRow(ctx, `INSERT INTO environment_quotas(id,tenant_id,cell_id,env_type,max_environments,max_per_owner,max_resources,max_ttl_hours,description,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING created_at`, q.ID, tenantID, cellID, envType, q.MaxEnvironments, q.MaxPerOwner, q.MaxResources,
		q.MaxTTLHours, q.Description, userID).Scan(&q.CreatedAt); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a quota for %s already exists; delete it first", scopeName(q.EnvType))
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment_quota.create",
		Target: "environment_quota:" + q.ID, Outcome: "success", RequestID: requestID, Payload: map[string]any{"env_type": q.EnvType,
			"max_environments": q.MaxEnvironments, "max_per_owner": q.MaxPerOwner, "max_resources": q.MaxResources, "max_ttl_hours": q.MaxTTLHours}}); err != nil {
		return nil, err
	}
	return &q, nil
}

// DeleteQuota removes a quota (audited).
func (s *Service) DeleteQuota(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, actor, requestID string) error {
	var envType *string
	if err := tx.QueryRow(ctx, `DELETE FROM environment_quotas WHERE id=$1 RETURNING env_type`, id).Scan(&envType); err != nil {
		return db.NotFound(err)
	}
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment_quota.delete",
		Target: "environment_quota:" + id, Outcome: "success", RequestID: requestID, Payload: map[string]any{"env_type": envType}})
	return err
}

// Quotas lists quotas with current usage.
func (s *Service) Quotas(ctx context.Context, tx pgx.Tx) ([]Quota, error) {
	rows, err := tx.Query(ctx, `SELECT q.id,coalesce(q.env_type,''),q.max_environments,q.max_per_owner,q.max_resources,q.max_ttl_hours,q.description,q.created_at,
		(SELECT count(*) FROM environments e WHERE e.status<>'torn_down' AND (q.env_type IS NULL OR e.type=q.env_type)),
		(SELECT count(*) FROM environment_resources r JOIN environments e ON e.id=r.environment_id
			WHERE e.status<>'torn_down' AND r.removed_at IS NULL AND NOT r.retire AND (q.env_type IS NULL OR e.type=q.env_type))
		FROM environment_quotas q ORDER BY q.env_type NULLS FIRST`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Quota, error) {
		var x Quota
		err := r.Scan(&x.ID, &x.EnvType, &x.MaxEnvironments, &x.MaxPerOwner, &x.MaxResources, &x.MaxTTLHours, &x.Description, &x.CreatedAt,
			&x.Usage.Environments, &x.Usage.Resources)
		return x, err
	})
}

func scopeName(envType string) string {
	if envType == "" {
		return "all environment types"
	}
	return envType + " environments"
}

// quotaCheck describes what an operation would add. exclude is an environment whose current
// usage is replaced (upgrades); ttlHours < 0 skips the TTL check.
type quotaCheck struct {
	envType, owner, exclude string
	newEnv                  bool
	resources, ttlHours     int
}

// checkQuotas enforces every quota that applies. A per-tenant advisory lock serializes checks so
// concurrent creates cannot both squeeze under a limit.
func (s *Service) checkQuotas(ctx context.Context, tx pgx.Tx, tenantID string, c quotaCheck) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('environment_quota:'||$1))`, tenantID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT coalesce(env_type,''),max_environments,max_per_owner,max_resources,max_ttl_hours FROM environment_quotas
		WHERE tenant_id=$1 AND (env_type IS NULL OR env_type=$2)`, tenantID, c.envType)
	if err != nil {
		return err
	}
	qs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Quota, error) {
		var x Quota
		return x, r.Scan(&x.EnvType, &x.MaxEnvironments, &x.MaxPerOwner, &x.MaxResources, &x.MaxTTLHours)
	})
	if err != nil {
		return err
	}
	exclude := c.exclude
	if exclude == "" {
		exclude = "00000000-0000-0000-0000-000000000000"
	}
	for _, q := range qs {
		scope := scopeName(q.EnvType)
		if q.MaxTTLHours != nil && c.ttlHours >= 0 {
			if c.ttlHours == 0 {
				return invalid("quota for %s requires a TTL of at most %dh", scope, *q.MaxTTLHours)
			}
			if c.ttlHours > *q.MaxTTLHours {
				return invalid("ttl %dh exceeds the quota for %s (%dh)", c.ttlHours, scope, *q.MaxTTLHours)
			}
		}
		var envs, mine, res int
		if err := tx.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM environments WHERE tenant_id=$1 AND status<>'torn_down' AND ($2='' OR type=$2) AND id<>$4::uuid),
			(SELECT count(*) FROM environments WHERE tenant_id=$1 AND status<>'torn_down' AND ($2='' OR type=$2) AND owner=$3 AND id<>$4::uuid),
			(SELECT count(*) FROM environment_resources r JOIN environments e ON e.id=r.environment_id
				WHERE e.tenant_id=$1 AND e.status<>'torn_down' AND ($2='' OR e.type=$2) AND r.removed_at IS NULL AND NOT r.retire AND e.id<>$4::uuid)`,
			tenantID, q.EnvType, c.owner, exclude).Scan(&envs, &mine, &res); err != nil {
			return err
		}
		add := 0
		if c.newEnv {
			add = 1
		}
		if q.MaxEnvironments != nil && add > 0 && envs+add > *q.MaxEnvironments {
			return quotaErr("quota for %s allows %d live environments; %d exist", scope, *q.MaxEnvironments, envs)
		}
		if q.MaxPerOwner != nil && add > 0 && mine+add > *q.MaxPerOwner {
			return quotaErr("quota for %s allows %d live environments per owner; %s has %d", scope, *q.MaxPerOwner, c.owner, mine)
		}
		if q.MaxResources != nil && res+c.resources > *q.MaxResources {
			return quotaErr("quota for %s allows %d resources; %d in use and this needs %d", scope, *q.MaxResources, res, c.resources)
		}
	}
	return nil
}

func quotaErr(f string, a ...any) error { return conflict("quota exceeded: %s", fmt.Sprintf(f, a...)) }

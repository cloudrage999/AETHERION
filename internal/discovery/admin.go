package discovery

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/secrets"
)

// ErrRetired is returned when work is requested against a retired connection.
var ErrRetired = errors.New("connection is retired")

// AdminError is a validation/conflict error from connection administration.
type AdminError struct {
	Code string // invalid | conflict
	Msg  string
}

func (e *AdminError) Error() string { return e.Msg }

// Patch is a partial connection update. It carries a reference to a secret, never a secret.
type Patch struct {
	Name           *string         `json:"name,omitempty"`
	Tier           *string         `json:"tier,omitempty"`
	ManagementMode *string         `json:"management_mode,omitempty"`
	ProjectID      *string         `json:"project_id,omitempty"`
	Config         *map[string]any `json:"config,omitempty"`
	SecretRef      *string         `json:"secret_ref,omitempty"`
	// Site moves the connection to the edge agents of a site; "" makes it central again.
	// It applies to jobs queued from then on.
	Site *string `json:"site,omitempty"`
	// DiscoverEveryMinutes changes the discovery schedule; 0 turns it off.
	DiscoverEveryMinutes *int `json:"discover_every_minutes,omitempty"`
}

// SiteRe is the syntax of a site name.
var SiteRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

var tiers = map[string]bool{"unspecified": true, "production": true, "non_production": true}
var modes = map[string]bool{"managed": true, "observed": true, "external": true, "imported": true}

// Update applies a patch to a live connection.
func (s *Service) Update(ctx context.Context, tx pgx.Tx, id string, p Patch) (*Connection, error) {
	c, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, ErrRetired
	}
	if p.Name != nil {
		n := strings.TrimSpace(*p.Name)
		if n == "" || len(n) > 100 {
			return nil, &AdminError{"invalid", "name must be 1-100 characters"}
		}
		c.Name = n
	}
	if p.Tier != nil {
		if !tiers[*p.Tier] {
			return nil, &AdminError{"invalid", "tier must be unspecified, production or non_production"}
		}
		c.Tier = *p.Tier
	}
	if p.ManagementMode != nil {
		if !modes[*p.ManagementMode] {
			return nil, &AdminError{"invalid", "management_mode must be managed, observed, external or imported"}
		}
		c.ManagementMode = *p.ManagementMode
	}
	if p.ProjectID != nil {
		if *p.ProjectID == "" {
			c.ProjectID = nil
		} else {
			c.ProjectID = p.ProjectID
		}
	}
	if p.Config != nil {
		for k := range *p.Config {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") {
				return nil, &AdminError{"invalid", "config must not contain secret material; use secret_ref"}
			}
		}
		if prov, ok := s.Registry.Get(c.Provider); ok {
			if err := prov.ValidateConfig(*p.Config); err != nil {
				return nil, &AdminError{"invalid", err.Error()}
			}
		}
		c.Config = *p.Config
	}
	if p.SecretRef != nil {
		if !secrets.ValidRef(*p.SecretRef) {
			return nil, &AdminError{"invalid", "secret_ref must be local:<name>, env:AETHER_SECRET_<NAME>, vault:<path> or plugin:<name>:<path>"}
		}
		var tenant string
		if err := tx.QueryRow(ctx, `UPDATE connections SET secret_ref=$2 WHERE id=$1 RETURNING tenant_id::text`, id, *p.SecretRef).Scan(&tenant); err != nil {
			return nil, err
		}
		if err := secrets.CheckRef(ctx, tx, tenant, *p.SecretRef); err != nil {
			return nil, err
		}
	}
	if p.Site != nil {
		switch {
		case *p.Site == "":
			c.Site = nil
		case SiteRe.MatchString(*p.Site):
			c.Site = p.Site
		default:
			return nil, &AdminError{"invalid", "site must be 1-63 lowercase letters, digits or '-'"}
		}
	}
	if p.DiscoverEveryMinutes != nil {
		n := *p.DiscoverEveryMinutes
		if n != 0 && (n < 5 || n > 43200) {
			return nil, &AdminError{"invalid", "discover_every_minutes must be 0 (off) or 5 to 43200"}
		}
		if _, err := tx.Exec(ctx, `UPDATE connections SET discover_every_minutes=$2::int,
			next_discovery_at=CASE WHEN last_discovery_at IS NOT NULL THEN greatest(now(), last_discovery_at + $2::int * interval '1 minute') ELSE next_discovery_at END WHERE id=$1`, id, n); err != nil {
			return nil, err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE connections SET name=$2,tier=$3,management_mode=$4,project_id=$5,config=$6,site=$7,updated_at=now() WHERE id=$1`,
		id, c.Name, c.Tier, c.ManagementMode, c.ProjectID, c.Config, c.Site)
	if err != nil {
		if strings.Contains(err.Error(), "connections_tenant_id_name_key") {
			return nil, &AdminError{"conflict", "a connection with that name already exists"}
		}
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Retire takes a connection out of service. It is refused while changes against it
// are in flight or discovery is running; inventory history and evidence are kept.
func (s *Service) Retire(ctx context.Context, tx pgx.Tx, id, actor, reason string) (*Connection, error) {
	c, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return c, nil
	}
	if strings.TrimSpace(reason) == "" {
		return nil, &AdminError{"invalid", "a reason is required to retire a connection"}
	}
	var inflight int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM change_requests WHERE connection_id=$1
		AND status IN ('planning','awaiting_approval','approved','executing','executed','verifying')`, id).Scan(&inflight); err != nil {
		return nil, err
	}
	if inflight > 0 {
		return nil, &AdminError{"conflict", "connection has changes in flight; finish or cancel them first"}
	}
	var running int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE status IN ('queued','leased') AND input->'connection'->>'id'=$1`, id).Scan(&running); err != nil {
		return nil, err
	}
	if running > 0 {
		return nil, &AdminError{"conflict", "connection has queued or running jobs"}
	}
	if _, err := tx.Exec(ctx, `UPDATE connections SET status='retired',management_mode='retired',retired_at=now(),retired_by=$2,retire_reason=$3,updated_at=now() WHERE id=$1`,
		id, actor, reason); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

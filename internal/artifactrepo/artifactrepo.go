// Package artifactrepo manages artifact repositories in container registries for delivery
// (CAP-DEL-005): a repository on an OCI registry connection is registered once, its tags are
// read from the registry's latest discovery, a tag can be imported as a supply-chain artifact
// with the digest the registry reported (not one typed by hand), and retention removes what
// nothing needs any more.
//
// Retention never touches a digest that a release contains, that something in the inventory
// is observed running, or that a protected tag points to. What is left is proposed as one
// oci_registry.delete_manifest change per digest; each change goes through the change
// pipeline (its plan re-reads the registry and lists the tags that would disappear, and
// change policy and approvals apply as for any destructive change).
package artifactrepo

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/supplychain"
)

// Error is a request error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Service manages artifact repositories.
type Service struct {
	Discovery   *discovery.Service
	Changes     *change.Service
	SupplyChain *supplychain.Service
}

// Input registers a repository.
type Input struct {
	Name         string   `json:"name"`
	ConnectionID string   `json:"connection_id"`
	Repository   string   `json:"repository"`
	ProtectTags  []string `json:"protect_tags"` // glob patterns such as latest or v*
}

// Repository is a registered artifact repository.
type Repository struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	ConnectionID string    `json:"connection_id"`
	Registry     string    `json:"registry"`
	Repository   string    `json:"repository"`
	ProtectTags  []string  `json:"protect_tags"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
}

// Image is one digest in the repository with the tags that point to it.
type Image struct {
	Digest     string   `json:"digest"`
	Tags       []string `json:"tags"`
	ArtifactID *string  `json:"artifact_id,omitempty"`
	Releases   []string `json:"releases"`
	Running    []string `json:"running_in"` // inventory entities whose state names the digest
	Protected  []string `json:"protected_by"`
}

// View is the repository's content as last discovered.
type View struct {
	Repository
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	Images     []Image    `json:"images"`
	Note       string     `json:"note,omitempty"`
}

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	repoRe = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$`)
	tagRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	globRe = regexp.MustCompile(`^[A-Za-z0-9_.*?\[\]-]{1,128}$`)
)

const maxRetention = 50

// Create registers a repository on an OCI registry connection.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Repository, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if !repoRe.MatchString(in.Repository) || len(in.Repository) > 255 {
		return nil, bad("repository is not a valid OCI repository name")
	}
	if len(in.ProtectTags) > 20 {
		return nil, bad("at most 20 protected tag patterns")
	}
	for _, g := range in.ProtectTags {
		if _, err := path.Match(g, ""); err != nil || !globRe.MatchString(g) {
			return nil, bad("protected tag pattern %q is not a valid glob", g)
		}
	}
	c, err := s.Discovery.Get(ctx, tx, in.ConnectionID)
	if err != nil {
		return nil, bad("connection not found")
	}
	if c.Provider != "oci_registry" {
		return nil, bad("connection %s is %s; artifact repositories live on oci_registry connections", c.Name, c.Provider)
	}
	if in.ProtectTags == nil {
		in.ProtectTags = []string{}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO artifact_repositories (id,tenant_id,cell_id,name,connection_id,repository,protect_tags,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, in.Name, c.ID, in.Repository, in.ProtectTags, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a repository with this name, or this repository on this connection, is already registered"}
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "artifact_repository.created", Target: "artifact_repository:" + id,
		Payload: map[string]any{"connection": c.ID, "repository": in.Repository, "protect_tags": in.ProtectTags}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `r.id::text,r.name,r.connection_id::text,COALESCE(c.config->>'url',''),r.repository,r.protect_tags,r.created_by,r.created_at`

func scan(r pgx.Row) (*Repository, error) {
	var x Repository
	err := r.Scan(&x.ID, &x.Name, &x.ConnectionID, &x.Registry, &x.Repository, &x.ProtectTags, &x.CreatedBy, &x.CreatedAt)
	return &x, err
}

// Get reads a repository.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Repository, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "artifact repository not found"}
	}
	x, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM artifact_repositories r JOIN connections c ON c.id=r.connection_id WHERE r.id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "artifact repository not found"}
	}
	return x, err
}

// List lists repositories.
func (s *Service) List(ctx context.Context, tx pgx.Tx) ([]Repository, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM artifact_repositories r JOIN connections c ON c.id=r.connection_id ORDER BY r.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Repository, error) {
		x, err := scan(r)
		return *x, err
	})
}

// View reads the repository's tags from the connection's last discovery and marks what each
// digest is used by.
func (s *Service) View(ctx context.Context, tx pgx.Tx, id string) (*View, error) {
	r, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	v := &View{Repository: *r, Images: []Image{}}
	var attrs map[string]any
	var seen time.Time
	err = tx.QueryRow(ctx, `SELECT attrs, last_seen FROM entities WHERE connection_id=$1 AND type='oci.repository' AND name=$2 AND lifecycle_state <> 'deleted'`,
		r.ConnectionID, r.Repository).Scan(&attrs, &seen)
	if errors.Is(err, pgx.ErrNoRows) {
		v.Note = "the repository has not been discovered yet; run discovery on the connection"
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	v.ObservedAt = &seen
	byDigest := map[string]*Image{}
	tags, _ := attrs["tags"].(map[string]any)
	for t, d := range tags {
		ds, _ := d.(string)
		if ds == "" {
			continue
		}
		im := byDigest[ds]
		if im == nil {
			im = &Image{Digest: ds, Tags: []string{}, Releases: []string{}, Running: []string{}, Protected: []string{}}
			byDigest[ds] = im
		}
		im.Tags = append(im.Tags, t)
	}
	for _, im := range byDigest {
		sort.Strings(im.Tags)
		if err := s.usage(ctx, tx, r, im); err != nil {
			return nil, err
		}
		v.Images = append(v.Images, *im)
	}
	sort.Slice(v.Images, func(i, j int) bool { return v.Images[i].Digest < v.Images[j].Digest })
	return v, nil
}

// usage fills what protects an image.
func (s *Service) usage(ctx context.Context, tx pgx.Tx, r *Repository, im *Image) error {
	var aid *string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM sc_artifacts WHERE digest=$1 ORDER BY created_at LIMIT 1`, im.Digest).Scan(&aid); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	im.ArtifactID = aid
	rows, err := tx.Query(ctx, `SELECT DISTINCT rl.version FROM dl_release_artifacts ra JOIN dl_releases rl ON rl.id=ra.release_id JOIN sc_artifacts a ON a.id=ra.artifact_id
		WHERE a.digest=$1 ORDER BY rl.version`, im.Digest)
	if err != nil {
		return err
	}
	if im.Releases, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT type||':'||name FROM entities WHERE lifecycle_state <> 'deleted' AND type NOT LIKE 'oci.%'
		AND (observed_state::text || attrs::text) LIKE '%' || $1 || '%' ORDER BY 1 LIMIT 20`, im.Digest)
	if err != nil {
		return err
	}
	if im.Running, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	if len(im.Releases) > 0 {
		im.Protected = append(im.Protected, "release "+strings.Join(im.Releases, ", "))
	}
	if len(im.Running) > 0 {
		im.Protected = append(im.Protected, "running in "+strings.Join(im.Running, ", "))
	}
	for _, t := range im.Tags {
		for _, g := range r.ProtectTags {
			if ok, _ := path.Match(g, t); ok {
				im.Protected = append(im.Protected, "tag "+t+" matches "+g)
			}
		}
	}
	return nil
}

// Import registers a tag's digest, as the registry reported it, as a supply-chain artifact.
func (s *Service) Import(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, tag string) (*supplychain.Artifact, error) {
	if !tagRe.MatchString(tag) {
		return nil, bad("tag is not valid")
	}
	v, err := s.View(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	for _, im := range v.Images {
		for _, t := range im.Tags {
			if t != tag {
				continue
			}
			host := strings.TrimPrefix(strings.TrimPrefix(v.Registry, "https://"), "http://")
			a, _, err := s.SupplyChain.CreateArtifact(ctx, tx, tenantID, cellID, actor, supplychain.ArtifactInput{Name: strings.TrimSuffix(host, "/") + "/" + v.Repository.Repository + ":" + tag,
				Digest: im.Digest, Kind: "container_image"})
			if err != nil {
				return nil, err
			}
			if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "artifact_repository.imported", Target: "artifact_repository:" + id,
				Payload: map[string]any{"tag": tag, "digest": im.Digest, "artifact_id": a.ID, "observed_at": v.ObservedAt}}); err != nil {
				return nil, err
			}
			return a, nil
		}
	}
	return nil, &Error{404, fmt.Sprintf("tag %s was not in the last discovery of %s", tag, v.Repository.Repository)}
}

// Candidate is an image retention would delete.
type Candidate struct {
	Digest   string   `json:"digest"`
	Tags     []string `json:"tags"`
	ChangeID *string  `json:"change_id,omitempty"`
}

// Retention is a retention plan or its outcome.
type Retention struct {
	RepositoryID string      `json:"repository_id"`
	ObservedAt   *time.Time  `json:"observed_at,omitempty"`
	Kept         []Image     `json:"kept"`
	Delete       []Candidate `json:"delete"`
	Applied      bool        `json:"applied"`
}

// Retain computes, and with apply requests, the deletion of unprotected images.
func (s *Service) Retain(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, id string, apply bool, corrID string) (*Retention, error) {
	v, err := s.View(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if v.ObservedAt == nil {
		return nil, &Error{409, v.Note}
	}
	out := &Retention{RepositoryID: id, ObservedAt: v.ObservedAt, Kept: []Image{}, Delete: []Candidate{}, Applied: apply}
	for _, im := range v.Images {
		if len(im.Protected) > 0 {
			out.Kept = append(out.Kept, im)
		} else if len(out.Delete) < maxRetention {
			out.Delete = append(out.Delete, Candidate{Digest: im.Digest, Tags: im.Tags})
		}
	}
	if !apply {
		return out, nil
	}
	for i := range out.Delete {
		c := &out.Delete[i]
		ch, _, err := s.Changes.Create(ctx, tx, tenantID, cellID, userID, actor, change.Request{ConnectionID: v.ConnectionID, Operation: "oci_registry.delete_manifest",
			Params: map[string]any{"repository": v.Repository.Repository, "digest": c.Digest}, Title: fmt.Sprintf("Retention: delete %s@%s (%s)", v.Repository.Repository, c.Digest[:19], strings.Join(c.Tags, ", ")),
			IdempotencyKey: "retention:" + id + ":" + c.Digest}, corrID)
		if err != nil {
			return nil, err
		}
		c.ChangeID = &ch.ID
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "artifact_repository.retention_requested", Target: "artifact_repository:" + id,
		Payload: map[string]any{"delete": out.Delete, "kept": len(out.Kept), "observed_at": v.ObservedAt}}); err != nil {
		return nil, err
	}
	return out, nil
}

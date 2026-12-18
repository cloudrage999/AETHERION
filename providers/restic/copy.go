package restic

// Backup repository migrations (CAP-MIG-032): snapshots move from one restic repository to
// another with restic copy, which re-encrypts them under the target's key. The target is
// created with the source's chunker parameters when it does not exist, so trees deduplicate
// and keep their ids; verification matches every source snapshot to its copy by id and tree
// and runs restic check on the target. The source is only read.

import (
	"context"
	"errors"
	"strings"

	"github.com/aetherion/aetherion/pkg/provider"
)

// CopyOutcome is one source snapshot after a copy or verification.
type CopyOutcome struct {
	ID       string `json:"id"`
	Tree     string `json:"tree"`
	Host     string `json:"host"`
	TargetID string `json:"target_id,omitempty"`
	Status   string `json:"status"` // copied | unchanged | match | missing | tree_differs
}

// pair opens both repositories; the target runner also gets the source as --from-repo.
func (p *Provider) pair(src, dst provider.Connection) (*runner, *runner, error) {
	s, err := p.open(src)
	if err != nil {
		return nil, nil, err
	}
	d, err := p.open(dst)
	if err != nil {
		return nil, nil, err
	}
	if s.cfg.accessKey != "" && d.cfg.accessKey != "" && (s.cfg.accessKey != d.cfg.accessKey || envVal(s.env, "AWS_SECRET_ACCESS_KEY") != envVal(d.env, "AWS_SECRET_ACCESS_KEY")) {
		return nil, nil, provider.Business("restic copy shares one set of S3 credentials; source and target S3 repositories need the same access key")
	}
	if s.cfg.repo == d.cfg.repo {
		return nil, nil, provider.Business("source and target are the same repository")
	}
	d.env = append(d.env, "RESTIC_FROM_REPOSITORY="+s.cfg.repo, "RESTIC_FROM_PASSWORD="+envVal(s.env, "RESTIC_PASSWORD"))
	if s.cfg.accessKey != "" && d.cfg.accessKey == "" {
		for _, e := range s.env {
			if strings.HasPrefix(e, "AWS_") {
				d.env = append(d.env, e)
			}
		}
	}
	d.secret = append(d.secret, s.secret...)
	return s, d, nil
}

func match(src []Snapshot, dst []Snapshot) []CopyOutcome {
	byOrig := map[string]Snapshot{}
	for _, t := range dst {
		if t.Original != "" {
			byOrig[t.Original] = t
		}
		byOrig[t.ID] = t
	}
	out := make([]CopyOutcome, 0, len(src))
	for _, s := range src {
		o := CopyOutcome{ID: s.ID, Tree: s.Tree, Host: s.Hostname, Status: "missing"}
		if t, ok := byOrig[s.ID]; ok {
			o.TargetID, o.Status = t.ID, "match"
			if t.Tree != s.Tree {
				o.Status = "tree_differs"
			}
		}
		out = append(out, o)
	}
	return out
}

// Copy copies every snapshot of src that dst does not hold yet, creating dst (with the
// source's chunker parameters) when it does not exist.
func (p *Provider) Copy(ctx context.Context, src, dst provider.Connection) ([]CopyOutcome, error) {
	s, d, err := p.pair(src, dst)
	if err != nil {
		return nil, err
	}
	before, err := s.snapshots(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := d.run(ctx, "cat", "config"); err != nil {
		var pe *provider.Error
		if !errors.As(err, &pe) || pe.Code != provider.CodeNotFound {
			return nil, err
		}
		if _, err := d.run(ctx, "init", "--copy-chunker-params"); err != nil {
			return nil, err
		}
	}
	had, err := d.snapshots(ctx)
	if err != nil {
		return nil, err
	}
	pre := match(before, had)
	if _, err := d.run(ctx, "copy"); err != nil {
		return nil, err
	}
	after, err := d.snapshots(ctx)
	if err != nil {
		return nil, err
	}
	out := match(before, after)
	for i := range out {
		switch {
		case out[i].Status != "match":
		case pre[i].Status == "match":
			out[i].Status = "unchanged"
		default:
			out[i].Status = "copied"
		}
	}
	return out, nil
}

// VerifyCopy matches every source snapshot to a target snapshot with the same tree and runs
// restic check on the target (reading readData of the pack data, for example "10%").
func (p *Provider) VerifyCopy(ctx context.Context, src, dst provider.Connection, readData string) ([]CopyOutcome, error) {
	s, d, err := p.pair(src, dst)
	if err != nil {
		return nil, err
	}
	a, err := s.snapshots(ctx)
	if err != nil {
		return nil, err
	}
	b, err := d.snapshots(ctx)
	if err != nil {
		return nil, err
	}
	args := []string{"check"}
	if readData != "" {
		if !subRe.MatchString(readData) {
			return nil, provider.Business("read_data must be a percentage or n/m")
		}
		args = append(args, "--read-data-subset="+readData)
	}
	if _, err := d.run(ctx, args...); err != nil {
		return nil, err
	}
	return match(a, b), nil
}

func envVal(env []string, key string) string {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, key+"="); ok {
			return v
		}
	}
	return ""
}

package nfs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"

	gonfs "github.com/willscott/go-nfs-client/nfs"

	"github.com/aetherion/aetherion/pkg/provider"
)

type params struct {
	path     string
	mode     uint32
	uid, gid *uint32
}

func parse(r provider.ChangeRequest) (params, error) {
	var ps params
	var err error
	if ps.path, err = clean(provider.StringParam(r.Params, "path")); err != nil {
		return ps, err
	}
	if r.Operation != "nfs.remove_dir" {
		if ps.mode, err = parseMode(provider.StringParam(r.Params, "mode")); err != nil {
			return ps, err
		}
	}
	for k, dst := range map[string]**uint32{"uid": &ps.uid, "gid": &ps.gid} {
		if _, ok := r.Params[k]; ok {
			v := provider.IntParam(r.Params, k, -1)
			if v < 0 || v > 1<<31 {
				return ps, provider.Business("%s must be a non-negative id", k)
			}
			u := uint32(v)
			*dst = &u
		}
	}
	switch r.Operation {
	case "nfs.create_dir", "nfs.set_permissions", "nfs.remove_dir":
	default:
		return ps, provider.Business("unknown operation %q", r.Operation)
	}
	return ps, nil
}

// dirState is what guards and verification read.
type dirState struct {
	exists, isDir bool
	mode          uint32
	uid, gid      uint32
	entries       int
	missing       []string // ancestors (and the leaf) that do not exist, root first
}

func (s *session) state(p string, countEntries bool) (dirState, error) {
	var st dirState
	segs := strings.Split(p, "/")
	for i := range segs {
		cur := "/" + path.Join(segs[:i+1]...)
		attr, err := s.v.Getattr(cur)
		if errors.Is(err, os.ErrNotExist) {
			for j := i; j < len(segs); j++ {
				st.missing = append(st.missing, path.Join(segs[:j+1]...))
			}
			return st, nil
		}
		if err != nil {
			return st, classify(err)
		}
		if attr.Type != 2 { // NF3DIR
			return st, provider.Business("%s exists and is not a directory", cur)
		}
		if i == len(segs)-1 {
			st.exists, st.isDir, st.mode, st.uid, st.gid = true, true, attr.FileMode&0o7777, attr.UID, attr.GID
		}
	}
	if countEntries {
		entries, err := s.v.ReadDirPlus("/" + p)
		if err != nil {
			return st, classify(err)
		}
		for _, e := range entries {
			if e.FileName != "." && e.FileName != ".." {
				st.entries++
			}
		}
	}
	return st, nil
}

func modeStr(m uint32) string { return fmt.Sprintf("%04o", m) }

// Plan reads the directory and states the exact steps.
func (p *Provider) Plan(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	return run(ctx, conn, func(s *session) (*provider.Plan, error) {
		if err := s.mount(); err != nil {
			return nil, err
		}
		st, err := s.state(ps.path, r.Operation == "nfs.remove_dir")
		if err != nil {
			return nil, err
		}
		ref := s.c.ref(ps.path)
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": st.exists}}
		if st.exists {
			pl.Facts["previous_mode"], pl.Facts["previous_uid"], pl.Facts["previous_gid"] = modeStr(st.mode), st.uid, st.gid
		}
		noop := func(d string) (*provider.Plan, error) {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "nfs.directory", ProviderRef: ref, Detail: d}}
			return pl, nil
		}
		matches := st.exists && st.mode == ps.mode && (ps.uid == nil || *ps.uid == st.uid) && (ps.gid == nil || *ps.gid == st.gid)
		switch r.Operation {
		case "nfs.create_dir":
			if matches {
				return noop("exists with the requested owner and mode")
			}
			if st.exists {
				return nil, provider.WithCode(provider.Business("directory exists with mode %s owner %d:%d; use nfs.set_permissions", modeStr(st.mode), st.uid, st.gid), provider.CodeConflict)
			}
			for _, m := range st.missing {
				pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "create", Type: "nfs.directory", ProviderRef: s.c.ref(m)})
				pl.Statements = append(pl.Statements, "MKDIR "+s.c.export+"/"+m)
			}
			pl.Statements = append(pl.Statements, "SETATTR "+s.c.export+"/"+ps.path+" mode="+modeStr(ps.mode)+owner(ps))
		case "nfs.set_permissions":
			if !st.exists {
				return nil, provider.WithCode(provider.Business("directory %s does not exist", ps.path), provider.CodeNotFound)
			}
			if matches {
				return noop("already " + modeStr(st.mode))
			}
			pl.Changes = []provider.PlannedChange{{Action: "update", Type: "nfs.directory", ProviderRef: ref, Detail: modeStr(st.mode) + " -> " + modeStr(ps.mode) + owner(ps)}}
			pl.Statements = []string{"SETATTR " + s.c.export + "/" + ps.path + " mode=" + modeStr(ps.mode) + owner(ps)}
		case "nfs.remove_dir":
			if !st.exists {
				return noop("already absent")
			}
			if st.entries > 0 {
				return nil, provider.Business("directory %s holds %d entries; only empty directories are removed", ps.path, st.entries)
			}
			pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "nfs.directory", ProviderRef: ref, Detail: "empty"}}
			pl.Statements = []string{"RMDIR " + s.c.export + "/" + ps.path}
		}
		return pl, nil
	})
}

func owner(ps params) string {
	var b strings.Builder
	if ps.uid != nil {
		fmt.Fprintf(&b, " uid=%d", *ps.uid)
	}
	if ps.gid != nil {
		fmt.Fprintf(&b, " gid=%d", *ps.gid)
	}
	return b.String()
}

func (s *session) setattr(p string, ps params) error {
	sa := gonfs.Sattr3{Mode: gonfs.SetMode{SetIt: true, Mode: ps.mode}}
	if ps.uid != nil {
		sa.UID = gonfs.SetUID{SetIt: true, UID: *ps.uid}
	}
	if ps.gid != nil {
		sa.GID = gonfs.SetUID{SetIt: true, UID: *ps.gid}
	}
	return classify(s.v.Setattr("/"+p, sa))
}

// Apply re-checks the guards and acts.
func (p *Provider) Apply(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	return run(ctx, conn, func(s *session) (*provider.ApplyResult, error) {
		if err := s.mount(); err != nil {
			return nil, err
		}
		st, err := s.state(ps.path, r.Operation == "nfs.remove_dir")
		if err != nil {
			return nil, err
		}
		var out []string
		switch r.Operation {
		case "nfs.create_dir":
			if st.exists {
				if st.mode == ps.mode && (ps.uid == nil || *ps.uid == st.uid) && (ps.gid == nil || *ps.gid == st.gid) {
					return &provider.ApplyResult{Applied: false, Output: []string{"directory already exists"}}, nil
				}
				return nil, provider.WithCode(provider.Business("directory now exists with other permissions"), provider.CodeConflict)
			}
			for _, m := range st.missing {
				perm := os.FileMode(0o755)
				if m == ps.path {
					perm = os.FileMode(ps.mode)
				}
				if _, err := s.v.Mkdir("/"+m, perm); err != nil && !errors.Is(err, os.ErrExist) {
					return &provider.ApplyResult{Applied: len(out) > 0, Output: out}, classify(err)
				}
				out = append(out, "MKDIR "+m)
			}
			if err := s.setattr(ps.path, ps); err != nil {
				return &provider.ApplyResult{Applied: true, Output: out}, err
			}
			out = append(out, "SETATTR "+ps.path)
		case "nfs.set_permissions":
			if !st.exists {
				return nil, provider.WithCode(provider.Business("directory %s does not exist", ps.path), provider.CodeNotFound)
			}
			if err := s.setattr(ps.path, ps); err != nil {
				return nil, err
			}
			out = append(out, "SETATTR "+ps.path)
		case "nfs.remove_dir":
			if !st.exists {
				return &provider.ApplyResult{Applied: false, Output: []string{"directory already absent"}}, nil
			}
			if st.entries > 0 {
				return nil, provider.Business("directory %s now holds %d entries; refusing", ps.path, st.entries)
			}
			if err := s.v.RmDir("/" + ps.path); err != nil {
				return nil, classify(err)
			}
			out = append(out, "RMDIR "+ps.path)
		}
		return &provider.ApplyResult{Applied: true, Output: out}, nil
	})
}

// Verify re-reads the directory over a fresh connection.
func (p *Provider) Verify(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	return run(ctx, conn, func(s *session) (*provider.VerifyResult, error) {
		if err := s.mount(); err != nil {
			return nil, err
		}
		st, err := s.state(ps.path, false)
		if err != nil {
			return nil, err
		}
		var checks []provider.Check
		switch r.Operation {
		case "nfs.create_dir", "nfs.set_permissions":
			checks = append(checks, provider.Check{Name: "directory exists", Passed: st.exists},
				provider.Check{Name: "mode is " + modeStr(ps.mode), Passed: st.exists && st.mode == ps.mode, Detail: modeStr(st.mode)})
			if ps.uid != nil {
				checks = append(checks, provider.Check{Name: fmt.Sprintf("owner uid is %d", *ps.uid), Passed: st.uid == *ps.uid, Detail: fmt.Sprint(st.uid)})
			}
			if ps.gid != nil {
				checks = append(checks, provider.Check{Name: fmt.Sprintf("group gid is %d", *ps.gid), Passed: st.gid == *ps.gid, Detail: fmt.Sprint(st.gid)})
			}
		case "nfs.remove_dir":
			checks = append(checks, provider.Check{Name: "directory is gone", Passed: !st.exists})
		}
		out := provider.Verified
		for _, c := range checks {
			if !c.Passed {
				out = provider.VerifyFailed
			}
		}
		return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
	})
}

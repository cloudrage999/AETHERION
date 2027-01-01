// Package nfs is the first-party NFS provider (CAP-INT-061): discovery of an NFSv3 server's
// exports, the configured export's capacity and its top-level directories, and verified
// directory operations inside that export (create a share directory with an owner and mode,
// change ownership and mode, remove an empty directory). It speaks NFSv3 and the MOUNT
// protocol over TCP in pure Go, so the worker needs no kernel NFS client and mounts nothing.
package nfs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	gonfs "github.com/willscott/go-nfs-client/nfs"
	"github.com/willscott/go-nfs-client/nfs/rpc"
	"github.com/willscott/go-nfs-client/nfs/xdr"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "nfs"

// Provider implements provider.Provider for NFS servers.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	exportRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,255}$`)
	segRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

type config struct {
	host, export string
	uid, gid     uint32
	nfsPort      int
	mountPort    int
}

func parseConfig(m map[string]any) (config, error) {
	c := config{host: provider.StringParam(m, "host"), export: provider.StringParam(m, "export"), uid: uint32(provider.IntParam(m, "uid", 0)),
		gid: uint32(provider.IntParam(m, "gid", 0)), nfsPort: provider.IntParam(m, "nfs_port", 0), mountPort: provider.IntParam(m, "mount_port", 0)}
	var errs []error
	if c.host == "" || strings.ContainsAny(c.host, "/?#@ ;()[]") {
		errs = append(errs, errors.New("host is required (a name or IPv4 address)"))
	}
	if !exportRe.MatchString(c.export) || strings.Contains(c.export, "..") {
		errs = append(errs, errors.New("export must be an absolute export path such as /srv/share"))
	}
	if (c.nfsPort == 0) != (c.mountPort == 0) || c.nfsPort < 0 || c.nfsPort > 65535 || c.mountPort < 0 || c.mountPort > 65535 {
		errs = append(errs, errors.New("set both nfs_port and mount_port, or neither (the portmapper is asked)"))
	}
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	dir := provider.ParamSpec{Name: "path", Type: "string", Required: true, Description: "Directory inside the export, relative (such as teams/payments)"}
	mode := provider.ParamSpec{Name: "mode", Type: "string", Default: "0770", Description: "Octal permission bits"}
	uid := provider.ParamSpec{Name: "uid", Type: "int", Description: "Owner user id (unchanged when omitted)"}
	gid := provider.ParamSpec{Name: "gid", Type: "int", Description: "Owner group id (unchanged when omitted)"}
	return provider.Capabilities{
		Name: Name, DisplayName: "NFS", Category: "storage", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"NFS-Ganesha 4.3 (NFSv3, VFS backend, Ubuntu 24.04 container)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "export", Type: "string", Required: true, Description: "Export path as the server's MOUNT protocol lists it"},
			{Name: "uid", Type: "int", Default: 0, Description: "AUTH_SYS user id the provider acts as"}, {Name: "gid", Type: "int", Default: 0},
			{Name: "nfs_port", Type: "int", Description: "Skip the portmapper: NFS port"}, {Name: "mount_port", Type: "int", Description: "Skip the portmapper: MOUNT port"}},
		SecretHint: "None: NFSv3 AUTH_SYS has no secret; restrict the export to the worker's address.",
		Operations: []provider.OperationSpec{
			{Name: "nfs.create_dir", Title: "Create directory", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates the directory (and missing parents) in the export, then sets its mode and owner.",
				Rollback:    "nfs.remove_dir while it is empty",
				Undo:        provider.UndoBy("nfs.remove_dir", "path"), Params: []provider.ParamSpec{dir, mode, uid, gid}},
			{Name: "nfs.set_permissions", Title: "Set owner and mode", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Changes a directory's mode and, when given, its owner. The plan records the previous values.",
				Rollback:    "set the previous values recorded in the plan",
				Undo:        provider.UndoBy("nfs.set_permissions", "path", "mode=$fact:previous_mode", "uid=$fact:previous_uid", "gid=$fact:previous_gid"), Params: []provider.ParamSpec{dir, mode, uid, gid}},
			{Name: "nfs.remove_dir", Title: "Remove empty directory", Support: provider.Supported, BaseRisk: "medium", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Removes a directory only when it is empty; never removes contents.", Rollback: "nfs.create_dir with the recorded owner and mode",
				Undo:   provider.UndoBy("nfs.create_dir", "path", "mode=$fact:previous_mode", "uid=$fact:previous_uid", "gid=$fact:previous_gid"),
				Params: []provider.ParamSpec{dir}},
		},
		Limitations: []string{"NFSv3 over TCP with AUTH_SYS only; NFSv4, Kerberos (RPCSEC_GSS) and UDP are not supported.",
			"Exports are listed, not configured: changing /etc/exports or a Ganesha EXPORT block is out of scope.",
			"Discovery lists the first 1000 top-level directories of the configured export; files are counted, not listed.",
			"No quotas: NFS has no portable quota protocol.",
			"Tested against NFS-Ganesha 4.3 in a container; Linux knfsd, NetApp and other servers are untested."},
		CatalogIDs: []string{"CAP-INT-061"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

// session is one MOUNT and NFS connection to the configured export.
type session struct {
	m      *gonfs.Mount
	v      *gonfs.Target
	c      config
	addr   string
	auth   rpc.Auth
	closed bool
}

func (s *session) close() {
	if s.closed {
		return
	}
	s.closed = true
	if s.v != nil {
		_ = s.m.Unmount()
		s.v.Close()
	}
	if s.m != nil {
		s.m.Close()
	}
}

// resolve returns the host's first IPv4 address allowed by the worker's egress policy.
func resolve(ctx context.Context, host string) (string, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return "", provider.WithCode(provider.Transient("cannot resolve "+host, err), provider.CodeUnavailable)
	}
	var last error
	for _, ip := range ips {
		if err := netguard.Current().Check(ip); err != nil {
			last = err
			continue
		}
		return ip.Unmap().String(), nil
	}
	if last != nil {
		return "", provider.Permanent("egress refused", last)
	}
	return "", provider.WithCode(provider.Business("no IPv4 address for %s", host), provider.CodeNotFound)
}

// run opens a session and runs fn, bounded by ctx: the RPC library has no contexts.
func run[T any](ctx context.Context, conn provider.Connection, fn func(s *session) (T, error)) (T, error) {
	var zero T
	c, err := parseConfig(conn.Config)
	if err != nil {
		return zero, provider.Permanent("invalid connection configuration", err)
	}
	addr, err := resolve(ctx, c.host)
	if err != nil {
		return zero, err
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	s := &session{c: c, addr: addr, auth: rpc.NewAuthUnix("aetherion", c.uid, c.gid).Auth()}
	go func() {
		v, err := func() (T, error) {
			var err error
			if c.mountPort != 0 {
				var cl *rpc.Client
				if cl, err = gonfs.DialServiceAtPort(addr, c.mountPort); err == nil {
					s.m = &gonfs.Mount{Client: cl}
				}
			} else {
				s.m, err = gonfs.DialMount(addr, time.Second)
			}
			if err != nil {
				return zero, provider.WithCode(provider.Transient("NFS server unreachable", err), provider.CodeUnavailable)
			}
			return fn(s)
		}()
		done <- result{v, err}
	}()
	tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	select {
	case r := <-done:
		s.close()
		return r.v, r.err
	case <-tctx.Done():
		go func() { <-done; s.close() }()
		return zero, provider.WithCode(provider.Transient("NFS server did not answer in time", tctx.Err()), provider.CodeUnavailable)
	}
}

// mount mounts the configured export (MNT) and connects to NFS.
func (s *session) mount() error {
	if s.v != nil {
		return nil
	}
	if s.c.nfsPort != 0 {
		res, err := s.m.Call(&struct {
			rpc.Header
			Dirpath string
		}{rpc.Header{Rpcvers: 2, Prog: gonfs.MountProg, Vers: gonfs.MountVers, Proc: gonfs.MountProc3MNT, Cred: s.auth, Verf: rpc.AuthNull}, s.c.export})
		if err != nil {
			return classify(err)
		}
		st, err := xdr.ReadUint32(res)
		if err != nil {
			return classify(err)
		}
		if st != gonfs.MNT3Ok {
			return mountErr(st)
		}
		fh, err := xdr.ReadOpaque(res)
		if err != nil {
			return classify(err)
		}
		cl, err := gonfs.DialServiceAtPort(s.addr, s.c.nfsPort)
		if err != nil {
			return provider.WithCode(provider.Transient("NFS port unreachable", err), provider.CodeUnavailable)
		}
		s.v, err = gonfs.NewTargetWithClient(cl, s.auth, fh, s.c.export, time.Second)
		return err
	}
	v, err := s.m.Mount(s.c.export, s.auth)
	if err != nil {
		return classify(err)
	}
	s.v = v
	return nil
}

func mountErr(st uint32) error {
	switch st {
	case gonfs.MNT3ErrNoEnt:
		return provider.WithCode(provider.Business("export not found"), provider.CodeNotFound)
	case gonfs.MNT3ErrAcces, gonfs.MNT3ErrPerm:
		return provider.WithCode(provider.Permanent("the server refused to mount the export for this client", nil), provider.CodeAuth)
	}
	return provider.Business("mount failed with status %d", st)
}

func classify(err error) error {
	switch {
	case err == nil:
		return nil
	case strings.Contains(err.Error(), "MNT3ERR_NOENT"):
		return provider.WithCode(provider.Business("export not found"), provider.CodeNotFound)
	case strings.Contains(err.Error(), "MNT3ERR_ACCES"), strings.Contains(err.Error(), "MNT3ERR_PERM"), errors.Is(err, os.ErrPermission):
		return provider.WithCode(provider.Permanent("permission denied", err), provider.CodeAuth)
	case errors.Is(err, os.ErrNotExist):
		return provider.WithCode(provider.Business("no such file or directory"), provider.CodeNotFound)
	case errors.Is(err, os.ErrExist):
		return provider.WithCode(provider.Business("already exists"), provider.CodeConflict)
	}
	var ne *gonfs.Error
	if errors.As(err, &ne) {
		return provider.Business("NFS error: %s", ne.ErrorString)
	}
	return provider.WithCode(provider.Transient("NFS request failed", err), provider.CodeUnavailable)
}

// exports lists the server's exports (MOUNT EXPORT).
func (s *session) exports() ([]export, error) {
	res, err := s.m.Call(&rpc.Header{Rpcvers: 2, Prog: gonfs.MountProg, Vers: gonfs.MountVers, Proc: gonfs.MountProc3Export, Cred: rpc.AuthNull, Verf: rpc.AuthNull})
	if err != nil {
		return nil, classify(err)
	}
	var out []export
	for i := 0; i < 10000; i++ {
		more, err := xdr.ReadUint32(res)
		if err != nil || more == 0 {
			return out, nil
		}
		dir, err := readString(res)
		if err != nil {
			return out, err
		}
		e := export{Path: dir}
		for j := 0; j < 1000; j++ {
			g, err := xdr.ReadUint32(res)
			if err != nil || g == 0 {
				break
			}
			name, err := readString(res)
			if err != nil {
				return out, err
			}
			e.Groups = append(e.Groups, name)
		}
		out = append(out, e)
	}
	return out, nil
}

type export struct {
	Path   string
	Groups []string
}

func readString(r interface{ Read([]byte) (int, error) }) (string, error) {
	b, err := xdr.ReadOpaque(r)
	return string(b), err
}

// fsstat is NFSv3 FSSTAT (procedure 18) on the export root.
type fsstat struct {
	TBytes, FBytes, ABytes, TFiles, FFiles, AFiles uint64
}

func (s *session) fsstat() (*fsstat, error) {
	res, err := s.v.Call(&struct {
		rpc.Header
		FH []byte
	}{rpc.Header{Rpcvers: 2, Prog: gonfs.Nfs3Prog, Vers: gonfs.Nfs3Vers, Proc: 18, Cred: s.auth, Verf: rpc.AuthNull}, rootFH(s.v)})
	if err != nil {
		return nil, classify(err)
	}
	st, err := xdr.ReadUint32(res)
	if err != nil {
		return nil, err
	}
	if err := gonfs.NFS3Error(st); err != nil {
		return nil, classify(err)
	}
	var attr gonfs.PostOpAttr
	if err := xdr.Read(res, &attr); err != nil {
		return nil, err
	}
	var f fsstat
	if err := xdr.Read(res, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

func rootFH(v *gonfs.Target) []byte {
	_, fh, err := v.Lookup("/")
	if err != nil {
		return nil
	}
	return fh
}

// clean validates a relative directory path inside the export.
func clean(p string) (string, error) {
	p = strings.Trim(p, "/")
	if p == "" {
		return "", provider.Business("path is required and cannot be the export root")
	}
	segs := strings.Split(p, "/")
	if len(segs) > 16 {
		return "", provider.Business("path has at most 16 levels")
	}
	for _, s := range segs {
		if !segRe.MatchString(s) || s == "." || s == ".." {
			return "", provider.Business("invalid path segment %q", s)
		}
	}
	return path.Join(segs...), nil
}

func parseMode(s string) (uint32, error) {
	if s == "" {
		s = "0770"
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o7777 {
		return 0, provider.Business("mode must be octal permission bits such as 0770")
	}
	if v&0o002 != 0 {
		return 0, provider.Business("world-writable directories are refused")
	}
	return uint32(v), nil
}

func (c config) ref(p string) string {
	r := "nfs://" + c.host + c.export
	if p != "" {
		r += "/" + p
	}
	return r
}

// Health mounts the export and reads its root.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	_, err := run(ctx, conn, func(s *session) (struct{}, error) {
		if err := s.mount(); err != nil {
			return struct{}{}, err
		}
		_, err := s.v.Getattr("/")
		return struct{}{}, classify(err)
	})
	return err
}

// Discover lists the exports, the configured export's capacity and its top-level directories.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	return run(ctx, conn, func(s *session) (*provider.Observation, error) {
		o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "NFSv3 MOUNT and NFS procedures", "not_inspected": []string{"file contents", "files below the top level"}}}
		srv := "nfs://" + s.c.host
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "nfs.server", Name: s.c.host, ProviderRef: srv, Attrs: map[string]any{"address": s.addr}, ObservedState: map[string]any{"reachable": true}})
		rel := func(a, b string) {
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
		}
		exps, err := s.exports()
		if err != nil {
			o.NotRead("export list not readable: "+err.Error(), provider.Scope{Type: "nfs.export"})
		}
		found := false
		for _, e := range exps {
			ref := "nfs://" + s.c.host + e.Path
			attrs := map[string]any{"clients": e.Groups}
			if len(e.Groups) == 0 {
				attrs["clients"] = []string{"*"}
			}
			found = found || e.Path == s.c.export
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "nfs.export", Name: e.Path, ProviderRef: ref, Attrs: attrs, ObservedState: map[string]any{}})
			rel(srv, ref)
		}
		if err := s.mount(); err != nil {
			return nil, err
		}
		exRef := s.c.ref("")
		state := map[string]any{"mounted": true}
		if st, err := s.fsstat(); err == nil {
			state["total_bytes"], state["free_bytes"], state["available_bytes"], state["total_files"], state["free_files"] = st.TBytes, st.FBytes, st.ABytes, st.TFiles, st.FFiles
		} else {
			o.Warnings = append(o.Warnings, "capacity not readable: "+err.Error())
		}
		if !found {
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "nfs.export", Name: s.c.export, ProviderRef: exRef, Attrs: map[string]any{"listed": false}, ObservedState: state})
			rel(srv, exRef)
		} else {
			for i := range o.Entities {
				if o.Entities[i].ProviderRef == exRef {
					o.Entities[i].ObservedState = state
				}
			}
		}
		entries, err := s.v.ReadDirPlus("/")
		if err != nil {
			return nil, classify(err)
		}
		files, dirs := 0, 0
		for _, e := range entries {
			if e.FileName == "." || e.FileName == ".." {
				continue
			}
			if !e.IsDir() {
				files++
				continue
			}
			if dirs++; dirs > 1000 {
				o.NotRead("directories discovered for the first 1000 only", provider.Scope{Type: "nfs.directory"})
				break
			}
			a := e.Attr.Attr
			ref := s.c.ref(e.FileName)
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "nfs.directory", Name: s.c.export + "/" + e.FileName, ProviderRef: ref,
				Attrs: map[string]any{"uid": a.UID, "gid": a.GID}, ObservedState: map[string]any{"mode": fmt.Sprintf("%04o", a.FileMode&0o7777)}})
			rel(exRef, ref)
		}
		for i := range o.Entities {
			if o.Entities[i].ProviderRef == exRef {
				o.Entities[i].ObservedState["top_level_files"] = files
			}
		}
		return o, nil
	})
}

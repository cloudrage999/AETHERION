package openstack

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type change struct {
	op, server, state, image, name string
	flavor, network, key           string
	groups                         []string
}

func parse(r provider.ChangeRequest) (change, error) {
	p := r.Params
	ch := change{op: r.Operation, server: provider.StringParam(p, "server"), state: provider.StringParam(p, "state"), image: provider.StringParam(p, "image_name")}
	switch r.Operation {
	case "openstack.set_power":
		if ch.state != "running" && ch.state != "stopped" {
			return ch, provider.Business("state must be running or stopped")
		}
	case "openstack.create_image":
		if !nameRe.MatchString(ch.image) {
			return ch, provider.Business("image_name must be 1-64 letters, digits, . _ -")
		}
	case "openstack.create_server":
		ch.server, ch.flavor, ch.image, ch.network = provider.StringParam(p, "name"), provider.StringParam(p, "flavor"), provider.StringParam(p, "image"), provider.StringParam(p, "network")
		ch.key, ch.groups = provider.StringParam(p, "key_name"), provider.StringListParam(p, "security_groups")
		if ch.flavor == "" || ch.image == "" || ch.network == "" {
			return ch, provider.Business("flavor, image and network are required")
		}
	default:
		return ch, provider.Business("unknown operation %q", r.Operation)
	}
	if !nameRe.MatchString(ch.server) {
		return ch, provider.Business("server must be a server name")
	}
	return ch, nil
}

type state struct {
	srv                    *server
	img, flv, img2, netwrk *named
}

func read(ctx context.Context, s *session, ch change) (state, error) {
	var st state
	var err error
	if st.srv, err = findServer(ctx, s, ch.server); err != nil {
		return st, err
	}
	switch ch.op {
	case "openstack.create_image":
		imgs, err := s.images(ctx)
		if err != nil {
			return st, err
		}
		st.img = find(imgs, ch.image)
	case "openstack.create_server":
		imgs, err := s.images(ctx)
		if err != nil {
			return st, err
		}
		st.img2 = find(imgs, ch.image)
		c, _ := s.svc("compute")
		var flv []named
		if err := listJSON(ctx, c, "/flavors", "flavors", &flv); err != nil {
			return st, err
		}
		st.flv = find(flv, ch.flavor)
		nc, err := s.svc("network")
		if err != nil {
			return st, err
		}
		var nets []named
		if err := listJSON(ctx, nc, "/v2.0/networks", "networks", &nets); err != nil {
			return st, err
		}
		st.netwrk = find(nets, ch.network)
	}
	return st, nil
}

func want(state string) string {
	if state == "running" {
		return "ACTIVE"
	}
	return "SHUTOFF"
}

func (ch change) done(st state) bool {
	switch ch.op {
	case "openstack.set_power":
		return st.srv != nil && st.srv.Status == want(ch.state)
	case "openstack.create_image":
		return st.img != nil
	case "openstack.create_server":
		return st.srv != nil
	}
	return false
}

// Plan states the exact change.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ch, err := parse(r)
	if err != nil {
		return nil, err
	}
	s, err := login(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := read(ctx, s, ch)
	if err != nil {
		return nil, err
	}
	return plan(ch, st, s)
}

func plan(ch change, st state, s *session) (*provider.Plan, error) {
	pl := &provider.Plan{Exact: true, TargetRef: "openstack://" + s.project + "/server/" + ch.server, Facts: map[string]any{}}
	add := func(action, typ, detail string) {
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: action, Type: typ, ProviderRef: pl.TargetRef, Detail: detail})
	}
	switch ch.op {
	case "openstack.create_server":
		if st.srv != nil {
			pl.Noop = true
			return pl, nil
		}
		for what, v := range map[string]*named{"flavor " + ch.flavor: st.flv, "image " + ch.image: st.img2, "network " + ch.network: st.netwrk} {
			if v == nil {
				return nil, provider.WithCode(provider.Business("%s does not exist", what), provider.CodeNotFound)
			}
		}
		if st.img2.Status != "active" {
			return nil, provider.Business("image %s is %s, not active", ch.image, st.img2.Status)
		}
		add("create", "openstack.server", fmt.Sprintf("flavor %s, image %s, network %s", st.flv.Name, st.img2.Name, st.netwrk.Name))
		return pl, nil
	}
	if st.srv == nil {
		return nil, provider.WithCode(provider.Business("server %s does not exist", ch.server), provider.CodeNotFound)
	}
	pl.TargetRef = "openstack://" + s.project + "/server/" + st.srv.ID
	pl.Facts["previous_status"] = st.srv.Status
	switch ch.op {
	case "openstack.set_power":
		if st.srv.Status != "ACTIVE" && st.srv.Status != "SHUTOFF" {
			return nil, provider.WithCode(provider.Business("server %s is %s; only ACTIVE or SHUTOFF servers are started or stopped", ch.server, st.srv.Status), provider.CodeConflict)
		}
		if ch.state == "stopped" {
			pl.Warnings = append(pl.Warnings, "services on the server become unavailable")
		}
		add("update", "openstack.server", st.srv.Status+" -> "+want(ch.state))
	case "openstack.create_image":
		add("create", "openstack.image", ch.image+" from "+ch.server)
		if st.srv.Status == "ACTIVE" {
			pl.Warnings = append(pl.Warnings, "the server is running: the image is crash-consistent unless the guest quiesces")
		}
	}
	if ch.done(st) {
		pl.Noop, pl.Changes, pl.Warnings = true, nil, nil
	}
	return pl, nil
}

func (p *Provider) waitServer(ctx context.Context, s *session, name, status string) error {
	deadline := time.Now().Add(15 * time.Minute)
	for {
		v, err := findServer(ctx, s, name)
		if err != nil {
			return err
		}
		if v != nil && v.Status == status {
			return nil
		}
		if v != nil && v.Status == "ERROR" {
			msg := "no fault given"
			if v.Fault != nil {
				msg = v.Fault.Message
			}
			return provider.Business("server %s went to ERROR: %s", name, msg)
		}
		if time.Now().After(deadline) {
			return provider.WithCode(provider.Transient("server "+name+" did not reach "+status, nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Poll):
		}
	}
}

func (p *Provider) waitImage(ctx context.Context, s *session, name string) error {
	deadline := time.Now().Add(30 * time.Minute)
	for {
		imgs, err := s.images(ctx)
		if err != nil {
			return err
		}
		if im := find(imgs, name); im != nil {
			switch im.Status {
			case "active":
				return nil
			case "killed", "deleted", "deactivated":
				return provider.Business("image %s is %s", name, im.Status)
			}
		}
		if time.Now().After(deadline) {
			return provider.WithCode(provider.Transient("image "+name+" did not become active", nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Poll):
		}
	}
}

func expect(code int, err error, ok ...int) error {
	if err != nil {
		return err
	}
	for _, c := range ok {
		if code == c {
			return nil
		}
	}
	if code == 409 {
		return provider.WithCode(provider.Business("OpenStack answered 409 (conflict)"), provider.CodeConflict)
	}
	return provider.Business("OpenStack answered %d", code)
}

// Apply makes the change and waits for it to settle.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ch, err := parse(r)
	if err != nil {
		return nil, err
	}
	s, err := login(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := read(ctx, s, ch)
	if err != nil {
		return nil, err
	}
	pl, err := plan(ch, st, s)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the requested state"}}, nil
	}
	c, _ := s.svc("compute")
	switch ch.op {
	case "openstack.set_power":
		action := map[string]any{"os-start": nil}
		if ch.state == "stopped" {
			action = map[string]any{"os-stop": nil}
		}
		code, err := c.Do(ctx, "POST", "/servers/"+st.srv.ID+"/action", action, nil)
		if err := expect(code, err, 202); err != nil {
			return nil, err
		}
		err = p.waitServer(ctx, s, ch.server, want(ch.state))
		if err != nil {
			return nil, err
		}
	case "openstack.create_image":
		code, err := c.Do(ctx, "POST", "/servers/"+st.srv.ID+"/action", map[string]any{"createImage": map[string]any{"name": ch.image, "metadata": map[string]string{"created_by": "aetherion"}}}, nil)
		if err := expect(code, err, 202); err != nil {
			return nil, err
		}
		if err := p.waitImage(ctx, s, ch.image); err != nil {
			return nil, err
		}
	case "openstack.create_server":
		body := map[string]any{"name": ch.server, "flavorRef": st.flv.ID, "imageRef": st.img2.ID, "networks": []any{map[string]any{"uuid": st.netwrk.ID}},
			"metadata": map[string]string{"created_by": "aetherion"}}
		if ch.key != "" {
			body["key_name"] = ch.key
		}
		if len(ch.groups) > 0 {
			var sg []any
			for _, g := range ch.groups {
				sg = append(sg, map[string]any{"name": g})
			}
			body["security_groups"] = sg
		}
		code, err := c.Do(ctx, "POST", "/servers", map[string]any{"server": body}, nil)
		if err := expect(code, err, 202); err != nil {
			return nil, err
		}
		if err := p.waitServer(ctx, s, ch.server, "ACTIVE"); err != nil {
			return nil, err
		}
	}
	return &provider.ApplyResult{Applied: true, Output: []string{ch.op + " " + ch.server}}, nil
}

// Verify reads the resource back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ch, err := parse(r)
	if err != nil {
		return nil, err
	}
	s, err := login(ctx, cn)
	if err != nil {
		return nil, err
	}
	st, err := read(ctx, s, ch)
	if err != nil {
		return nil, err
	}
	ok, detail := ch.done(st), "server not found"
	switch {
	case ch.op == "openstack.create_image" && st.img != nil:
		ok, detail = st.img.Status == "active", "image "+st.img.Name+" is "+st.img.Status
	case ch.op == "openstack.create_server" && st.srv != nil:
		ok, detail = st.srv.Status == "ACTIVE", "server is "+st.srv.Status
	case st.srv != nil:
		detail = "server is " + st.srv.Status
	}
	out := provider.Verified
	if !ok && ((st.srv != nil && (st.srv.Status == "BUILD" || st.srv.Task != "")) || (st.img != nil && slices.Contains([]string{"queued", "saving"}, st.img.Status))) {
		return nil, provider.Settling(detail)
	}
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: ch.op, Passed: ok, Detail: detail}}}, nil
}

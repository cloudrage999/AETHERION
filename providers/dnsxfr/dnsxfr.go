// Package dnsxfr reads zones from any authoritative DNS server by zone transfer (AXFR, RFC
// 5936), so a zone hosted on BIND, Knot, NSD, Windows DNS or another PowerDNS can be migrated
// (CAP-MIG-033). It is read-only: it has no operations, and the server must allow transfers
// to the worker's address.
package dnsxfr

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "dnsxfr"

// Provider implements provider.Provider and provider.ZoneSource.
type Provider struct{}

// New returns the provider.
func New() *Provider { return &Provider{} }

var labelRe = regexp.MustCompile(`^([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+$`)

const (
	typeAXFR    = dnsmessage.Type(252)
	typeCAA     = dnsmessage.Type(257)
	maxRecords  = 50000
	xferTimeout = 60 * time.Second
)

type config struct {
	address string
	zones   []string
}

func fqdn(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

func parseConfig(m map[string]any) (config, error) {
	c := config{address: provider.StringParam(m, "address")}
	if _, _, err := net.SplitHostPort(c.address); err != nil {
		return c, provider.Business("address must be host:port of the DNS server")
	}
	for _, z := range provider.StringListParam(m, "zones") {
		z = fqdn(z)
		if !labelRe.MatchString(z) {
			return c, provider.Business("zone %q is not a domain name", z)
		}
		c.zones = append(c.zones, z)
	}
	if len(c.zones) == 0 {
		return c, provider.Business("zones must list the zones this connection may transfer")
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "DNS zone transfer (AXFR)", Category: "network", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"PowerDNS Authoritative 4.9 as transfer source"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "address", Type: "string", Required: true, Description: "host:port of the authoritative server"},
			{Name: "zones", Type: "string_list", Required: true, Description: "Zones this connection may transfer"}},
		SecretHint: "None: transfers are unauthenticated (allow the worker's address on the server).",
		Limitations: []string{"Read-only: zones are exported for migration; nothing is changed on the server.",
			"TSIG-signed transfers and IXFR are not supported; the server must allow AXFR from the worker's address.",
			"A, AAAA, CNAME, MX, TXT, NS, SRV, PTR and CAA are exported; SOA and DNSSEC records are skipped and counted, other types are counted as skipped."},
		CatalogIDs: []string{"CAP-MIG-033"},
	}
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

// Health asks the server for each zone's SOA.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return err
	}
	for _, z := range c.zones {
		if _, err := soa(ctx, c.address, z); err != nil {
			return err
		}
	}
	return nil
}

// Discover reports the server and each zone's serial.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	root := "dns://" + c.address
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "dns.server", Name: c.address, ProviderRef: root})
	for _, z := range c.zones {
		serial, err := soa(ctx, c.address, z)
		if err != nil {
			o.NotRead(z+": "+err.Error(), provider.Scope{Type: "dns.zone", Under: root + "/" + z})
			continue
		}
		ref := root + "/" + z
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "dns.zone", Name: z, ProviderRef: ref, ObservedState: map[string]any{"serial": serial}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	return o, nil
}

// Plan refuses: the provider has no operations.
func (p *Provider) Plan(context.Context, provider.Connection, provider.ChangeRequest) (*provider.Plan, error) {
	return nil, provider.Business("dnsxfr is read-only")
}

// Apply refuses: the provider has no operations.
func (p *Provider) Apply(context.Context, provider.Connection, provider.ChangeRequest) (*provider.ApplyResult, error) {
	return nil, provider.Business("dnsxfr is read-only")
}

// Verify refuses: the provider has no operations.
func (p *Provider) Verify(context.Context, provider.Connection, provider.ChangeRequest) (*provider.VerifyResult, error) {
	return nil, provider.Business("dnsxfr is read-only")
}

func question(name string, qt dnsmessage.Type, id uint16) ([]byte, error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{{Name: n, Type: qt, Class: dnsmessage.ClassINET}}}
	return m.Pack()
}

func dial(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Control: netguard.Control, Timeout: 10 * time.Second}
	cn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, provider.Transient("cannot reach the DNS server", err)
	}
	return cn, nil
}

func send(cn net.Conn, b []byte) error {
	buf := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(buf, uint16(len(b)))
	copy(buf[2:], b)
	_, err := cn.Write(buf)
	return err
}

func recv(cn net.Conn) (*dnsmessage.Message, error) {
	var l [2]byte
	if _, err := io.ReadFull(cn, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(cn, b); err != nil {
		return nil, err
	}
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		return nil, fmt.Errorf("malformed DNS message: %w", err)
	}
	return &m, nil
}

// soa asks for the zone's SOA over TCP and returns its serial.
func soa(ctx context.Context, addr, zone string) (uint32, error) {
	cn, err := dial(ctx, addr)
	if err != nil {
		return 0, err
	}
	defer cn.Close()
	_ = cn.SetDeadline(time.Now().Add(10 * time.Second))
	id := uint16(time.Now().UnixNano())
	q, err := question(zone, dnsmessage.TypeSOA, id)
	if err != nil {
		return 0, err
	}
	if err := send(cn, q); err != nil {
		return 0, err
	}
	m, err := recv(cn)
	if err != nil {
		return 0, provider.Transient("no answer from the DNS server", err)
	}
	if m.RCode != dnsmessage.RCodeSuccess || !m.Authoritative {
		return 0, provider.Business("the server is not authoritative for %s (%s)", zone, strings.TrimPrefix(m.RCode.String(), "RCode"))
	}
	for _, a := range m.Answers {
		if s, ok := a.Body.(*dnsmessage.SOAResource); ok {
			return s.Serial, nil
		}
	}
	return 0, provider.Business("no SOA for %s", zone)
}

func name(n dnsmessage.Name) string { return strings.ToLower(n.String()) }

// render turns a resource into zone-file contents; ok is false for types it does not carry.
func render(r dnsmessage.Resource) (typ, content string, ok bool) {
	switch b := r.Body.(type) {
	case *dnsmessage.AResource:
		return "A", net.IP(b.A[:]).String(), true
	case *dnsmessage.AAAAResource:
		return "AAAA", net.IP(b.AAAA[:]).String(), true
	case *dnsmessage.CNAMEResource:
		return "CNAME", name(b.CNAME), true
	case *dnsmessage.NSResource:
		return "NS", name(b.NS), true
	case *dnsmessage.PTRResource:
		return "PTR", name(b.PTR), true
	case *dnsmessage.MXResource:
		return "MX", strconv.Itoa(int(b.Pref)) + " " + name(b.MX), true
	case *dnsmessage.SRVResource:
		return "SRV", fmt.Sprintf("%d %d %d %s", b.Priority, b.Weight, b.Port, name(b.Target)), true
	case *dnsmessage.TXTResource:
		parts := make([]string, len(b.TXT))
		for i, t := range b.TXT {
			parts[i] = strconv.Quote(t)
		}
		return "TXT", strings.Join(parts, " "), true
	case *dnsmessage.UnknownResource:
		if r.Header.Type == typeCAA && len(b.Data) >= 2 {
			tl := int(b.Data[1])
			if 2+tl <= len(b.Data) {
				return "CAA", fmt.Sprintf("%d %s %q", b.Data[0], string(b.Data[2:2+tl]), string(b.Data[2+tl:])), true
			}
		}
	}
	return "", "", false
}

// ExportZone transfers the zone with AXFR.
func (p *Provider) ExportZone(ctx context.Context, cn provider.Connection, zone string) (*provider.ZoneExport, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	zone = fqdn(zone)
	if !slices.Contains(c.zones, zone) {
		return nil, provider.Business("zone %s is not one of the connection's zones", zone)
	}
	conn, err := dial(ctx, c.address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(xferTimeout))
	id := uint16(time.Now().UnixNano())
	q, err := question(zone, typeAXFR, id)
	if err != nil {
		return nil, err
	}
	if err := send(conn, q); err != nil {
		return nil, provider.Transient("cannot send the transfer request", err)
	}
	ex := &provider.ZoneExport{Zone: zone, Source: "axfr " + c.address, Skipped: map[string]int{}}
	type key struct{ name, typ string }
	sets := map[key]*provider.ZoneRRSet{}
	soas, n := 0, 0
	for soas < 2 {
		m, err := recv(conn)
		if err != nil {
			return nil, provider.Transient("the transfer ended early", err)
		}
		if m.ID != id {
			return nil, provider.Permanent("the transfer answer has the wrong id", nil)
		}
		if m.RCode != dnsmessage.RCodeSuccess {
			return nil, provider.WithCode(provider.Business("the server refused the transfer of %s (%s): allow AXFR from the worker's address",
				zone, strings.TrimPrefix(m.RCode.String(), "RCode")), provider.CodeAuth)
		}
		if len(m.Answers) == 0 {
			return nil, provider.Business("the server sent an empty transfer for %s", zone)
		}
		for _, a := range m.Answers {
			if n++; n > maxRecords {
				return nil, provider.Business("the zone has more than %d records", maxRecords)
			}
			if s, ok := a.Body.(*dnsmessage.SOAResource); ok {
				if soas == 0 {
					ex.Serial = s.Serial
				}
				soas++
				if soas == 1 {
					ex.Skipped["SOA"]++
				}
				continue
			}
			typ, content, ok := render(a)
			if !ok {
				t := strings.TrimPrefix(a.Header.Type.String(), "Type")
				ex.Skipped[t]++
				continue
			}
			k := key{name(a.Header.Name), typ}
			rs := sets[k]
			if rs == nil {
				rs = &provider.ZoneRRSet{Name: k.name, Type: typ, TTL: int(a.Header.TTL)}
				sets[k] = rs
			}
			rs.TTL = min(rs.TTL, int(a.Header.TTL))
			rs.Records = append(rs.Records, content)
		}
	}
	for _, rs := range sets {
		sort.Strings(rs.Records)
		rs.Records = slices.Compact(rs.Records)
		ex.RRSets = append(ex.RRSets, *rs)
	}
	sort.Slice(ex.RRSets, func(i, j int) bool {
		if ex.RRSets[i].Name != ex.RRSets[j].Name {
			return ex.RRSets[i].Name < ex.RRSets[j].Name
		}
		return ex.RRSets[i].Type < ex.RRSets[j].Type
	})
	return ex, nil
}

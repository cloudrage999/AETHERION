package libvirt

// Cold virtual machine migration between two libvirt hosts (CAP-MIG-023). A sync pass copies
// each machine's disk volumes, backing images first, by streaming them through the worker,
// and defines the machine on the target with its source definition. A verify pass hashes every
// volume on both hosts and compares the definitions. The source is never modified, and the
// target machine is never started here: starting it is a change of its own.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	golibvirt "github.com/digitalocean/go-libvirt"

	"github.com/aetherion/aetherion/pkg/provider"
)

// MaxVolumeBytes bounds one volume copied through the worker.
const MaxVolumeBytes = 256 << 30

// MigrationItem is the outcome for one volume or definition of one machine.
type MigrationItem struct {
	Machine      string
	Item         string // volume name, or "definition"
	Digest       string
	TargetDigest string
	Status       string // copied | unchanged | match | mismatch | missing_on_target | error
	Error        string
	Bytes        int64
	Note         string
}

type volume struct {
	name, pool, path, format, backing string
	capacity                          uint64
	vol                               golibvirt.StorageVol
}

type volXML struct {
	Name     string `xml:"name"`
	Capacity uint64 `xml:"capacity"`
	Target   struct {
		Path   string `xml:"path"`
		Format struct {
			Type string `xml:"type,attr"`
		} `xml:"format"`
	} `xml:"target"`
	BackingStore struct {
		Path   string `xml:"path"`
		Format struct {
			Type string `xml:"type,attr"`
		} `xml:"format"`
	} `xml:"backingStore"`
}

func lookupVolume(l *golibvirt.Libvirt, p string) (*volume, error) {
	v, err := l.StorageVolLookupByPath(p)
	if err != nil {
		return nil, classify(err)
	}
	pool, err := l.StoragePoolLookupByVolume(v)
	if err != nil {
		return nil, classify(err)
	}
	x, err := l.StorageVolGetXMLDesc(v, 0)
	if err != nil {
		return nil, classify(err)
	}
	var vx volXML
	if err := xml.Unmarshal([]byte(x), &vx); err != nil {
		return nil, provider.Business("unreadable volume XML for %s", p)
	}
	return &volume{name: v.Name, pool: pool.Name, path: vx.Target.Path, format: vx.Target.Format.Type, backing: vx.BackingStore.Path, capacity: vx.Capacity, vol: v}, nil
}

// chain returns the disk volumes of a machine with their backing images, backing first.
func chain(l *golibvirt.Libvirt, d *domainXML) ([]*volume, error) {
	var out []*volume
	seen := map[string]bool{}
	for _, disk := range d.Devices.Disks {
		if disk.Device != "" && disk.Device != "disk" {
			continue
		}
		p := disk.Source.File
		if p == "" && disk.Source.Pool != "" {
			pool, err := l.StoragePoolLookupByName(disk.Source.Pool)
			if err != nil {
				return nil, classify(err)
			}
			v, err := l.StorageVolLookupByName(pool, disk.Source.Volume)
			if err != nil {
				return nil, classify(err)
			}
			if p, err = l.StorageVolGetPath(v); err != nil {
				return nil, classify(err)
			}
		}
		if p == "" {
			return nil, provider.Business("disk %s is not a file or pool volume; only volume-backed disks migrate", disk.Target.Dev)
		}
		var disks []*volume
		for depth := 0; p != "" && depth < 8; depth++ {
			v, err := lookupVolume(l, p)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			disks = append([]*volume{v}, disks...)
			p = v.backing
		}
		for _, v := range disks {
			if !seen[v.path] {
				seen[v.path] = true
				out = append(out, v)
			}
		}
	}
	return out, nil
}

// download streams a volume to a temporary file and returns it with its SHA-256.
func download(l *golibvirt.Libvirt, v golibvirt.StorageVol) (*os.File, string, int64, error) {
	f, err := os.CreateTemp("", "aeth-vol-*")
	if err != nil {
		return nil, "", 0, provider.Transient("worker scratch space", err)
	}
	os.Remove(f.Name())
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(f, h), max: MaxVolumeBytes}
	if err := l.StorageVolDownload(v, cw, 0, 0, 0); err != nil {
		f.Close()
		return nil, "", 0, classify(err)
	}
	if cw.over {
		f.Close()
		return nil, "", 0, provider.Business("volume larger than %d GiB", MaxVolumeBytes>>30)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, "", 0, err
	}
	return f, "sha256:" + hex.EncodeToString(h.Sum(nil)), cw.n, nil
}

func hashVolume(l *golibvirt.Libvirt, v golibvirt.StorageVol) (string, error) {
	f, d, _, err := download(l, v)
	if err != nil {
		return "", err
	}
	f.Close()
	return d, nil
}

type countWriter struct {
	w    io.Writer
	n    int64
	max  int64
	over bool
}

func (c *countWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	if c.n > c.max {
		c.over = true
		return 0, io.ErrShortWrite
	}
	return c.w.Write(p)
}

var domainTypeRe = regexp.MustCompile(`^<domain type=['"][a-z]+['"]`)

// migratedFrom reads the migration marker of a target definition.
func migratedFrom(x string) string {
	var d struct {
		Metadata struct {
			M *struct {
				Source string `xml:"source"`
			} `xml:"https://aetherion.dev/libvirt/1 migration"`
		} `xml:"metadata"`
	}
	if xml.Unmarshal([]byte(x), &d) != nil || d.Metadata.M == nil {
		return ""
	}
	return d.Metadata.M.Source
}

// targetDefinition is the source definition with the target's domain type and a marker naming
// the source, so later passes may update what an earlier pass created and nothing else.
func targetDefinition(x, dtype, source string) string {
	x = domainTypeRe.ReplaceAllString(strings.TrimSpace(x), `<domain type='`+dtype+`'`)
	marker := `<aeth:migration xmlns:aeth="` + metaNS + `"><aeth:source>` + xmlEscape(source) + `</aeth:source></aeth:migration>`
	if i := strings.Index(x, "<metadata>"); i >= 0 {
		return x[:i+len("<metadata>")] + marker + x[i+len("<metadata>"):]
	}
	if i := strings.Index(x, "</name>"); i >= 0 {
		return x[:i+len("</name>")] + "<metadata>" + marker + "</metadata>" + x[i+len("</name>"):]
	}
	return x
}

func comparable(d *domainXML) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%d|%d", d.Name, d.UUID, memoryMB(d), d.VCPU)
	for _, disk := range d.Devices.Disks {
		fmt.Fprintf(&b, "|disk:%s:%s", disk.Target.Dev, disk.Source.File+disk.Source.Pool+"/"+disk.Source.Volume)
	}
	for _, n := range d.Devices.Interfaces {
		fmt.Fprintf(&b, "|nic:%s:%s%s", n.MAC.Address, n.Source.Network, n.Source.Bridge)
	}
	return b.String()
}

// MigratePass runs one sync (verify false) or verify pass for the named machines.
func MigratePass(ctx context.Context, src, dst provider.Connection, machines []string, verify bool) ([]MigrationItem, error) {
	sl, sc, err := open(ctx, src)
	if err != nil {
		return nil, err
	}
	defer sl.Disconnect()
	tl, _, err := open(ctx, dst)
	if err != nil {
		return nil, err
	}
	defer tl.Disconnect()
	var out []MigrationItem
	for _, name := range machines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		items, err := migrateOne(sl, tl, sc, name, verify)
		if err != nil {
			out = append(out, MigrationItem{Machine: name, Item: "machine", Status: "error", Error: err.Error()})
			continue
		}
		out = append(out, items...)
	}
	return out, nil
}

func migrateOne(sl, tl *golibvirt.Libvirt, sc config, name string, verify bool) ([]MigrationItem, error) {
	if !nameRe.MatchString(name) {
		return nil, provider.Business("invalid machine name")
	}
	src, err := readVM(sl, name)
	if err != nil {
		return nil, err
	}
	if !src.exists {
		return nil, provider.WithCode(provider.Business("machine %s not found on the source", name), provider.CodeNotFound)
	}
	srcXML, err := sl.DomainGetXMLDesc(src.dom, golibvirt.DomainXMLInactive)
	if err != nil {
		return nil, classify(err)
	}
	vols, err := chain(sl, src.d)
	if err != nil {
		return nil, err
	}
	tgt, err := readVM(tl, name)
	if err != nil {
		return nil, err
	}
	var tgtXML string
	if tgt.exists {
		if tgtXML, err = tl.DomainGetXMLDesc(tgt.dom, golibvirt.DomainXMLInactive); err != nil {
			return nil, classify(err)
		}
	}
	sourceRef := sc.ref(name)
	ours := tgt.exists && migratedFrom(tgtXML) == sourceRef
	note := ""
	if src.state != "shutoff" {
		note = "source was " + src.state + ": disk copies are crash-consistent at best; shut it off before the final pass"
	}
	var out []MigrationItem
	if !verify {
		if tgt.exists && !ours {
			return nil, provider.WithCode(provider.Business("a machine named %s already exists on the target and was not created by this migration", name), provider.CodeConflict)
		}
		if tgt.exists && tgt.state != "shutoff" {
			return nil, provider.WithCode(provider.Business("the target machine %s is %s; shut it off before another pass", name, tgt.state), provider.CodeConflict)
		}
		for _, n := range src.d.Devices.Interfaces {
			if n.Source.Network != "" {
				if _, err := tl.NetworkLookupByName(n.Source.Network); err != nil {
					return nil, provider.Business("network %s does not exist on the target", n.Source.Network)
				}
			}
		}
	}
	for _, v := range vols {
		it := MigrationItem{Machine: name, Item: v.pool + "/" + v.name, Note: note}
		f, digest, size, err := download(sl, v.vol)
		if err != nil {
			return nil, err
		}
		it.Digest = digest
		func() {
			defer f.Close()
			pool, err := tl.StoragePoolLookupByName(v.pool)
			if err != nil {
				it.Status, it.Error = "error", "pool "+v.pool+" does not exist on the target"
				return
			}
			tv, err := tl.StorageVolLookupByName(pool, v.name)
			exists := err == nil
			if exists {
				if it.TargetDigest, err = hashVolume(tl, tv); err != nil {
					it.Status, it.Error = "error", err.Error()
					return
				}
				if tp, _ := tl.StorageVolGetPath(tv); tp != v.path {
					it.Status, it.Error = "error", "the target pool keeps the volume at "+tp+", not "+v.path+"; pools must use the same path"
					return
				}
			}
			if verify {
				switch {
				case !exists:
					it.Status = "missing_on_target"
				case it.TargetDigest == digest:
					it.Status = "match"
				default:
					it.Status = "mismatch"
				}
				return
			}
			if exists && it.TargetDigest == digest {
				it.Status = "unchanged"
				return
			}
			if exists {
				// Only volumes of a machine this migration defined are replaced; shared backing
				// images that differ are an error, never overwritten.
				if !ours || isBacking(v, vols) {
					it.Status, it.Error = "error", "the target already has a different "+v.name+"; it is not replaced"
					return
				}
				if err := tl.StorageVolDelete(tv, 0); err != nil {
					it.Status, it.Error = "error", classify(err).Error()
					return
				}
			}
			backing := ""
			if v.backing != "" {
				backing = `<backingStore><path>` + xmlEscape(v.backing) + `</path><format type="qcow2"/></backingStore>`
			}
			format := v.format
			if format == "" {
				format = "raw"
			}
			nv, err := tl.StorageVolCreateXML(pool, fmt.Sprintf(`<volume><name>%s</name><capacity unit="bytes">%d</capacity><target><format type="%s"/></target>%s</volume>`,
				xmlEscape(v.name), v.capacity, xmlEscape(format), backing), 0)
			if err != nil {
				it.Status, it.Error = "error", classify(err).Error()
				return
			}
			if tp, _ := tl.StorageVolGetPath(nv); tp != v.path {
				_ = tl.StorageVolDelete(nv, 0)
				it.Status, it.Error = "error", "the target pool keeps volumes at "+path.Dir(tp)+", not "+path.Dir(v.path)+"; pools must use the same path"
				return
			}
			if err := tl.StorageVolUpload(nv, f, 0, uint64(size), 0); err != nil {
				it.Status, it.Error = "error", classify(err).Error()
				return
			}
			if it.TargetDigest, err = hashVolume(tl, nv); err != nil || it.TargetDigest != digest {
				it.Status, it.Error = "error", "the uploaded volume does not hash to the source digest"
				return
			}
			it.Status, it.Bytes = "copied", size
		}()
		out = append(out, it)
	}
	def := MigrationItem{Machine: name, Item: "definition", Digest: comparable(src.d)}
	if verify {
		switch {
		case !tgt.exists:
			def.Status = "missing_on_target"
		case src.state != "shutoff":
			def.Status, def.Error = "source_running", "the source machine is "+src.state+"; shut it off and sync again before cutover"
		default:
			def.TargetDigest = comparable(tgt.d)
			def.Status = map[bool]string{true: "match", false: "mismatch"}[def.TargetDigest == def.Digest && ours]
			if !ours {
				def.Error = "the target machine was not created by this migration"
			}
		}
		return append(out, def), nil
	}
	for _, it := range out {
		if it.Status == "error" {
			def.Status, def.Error = "error", "not defined: a volume failed"
			return append(out, def), nil
		}
	}
	dom, err := tl.DomainDefineXML(targetDefinition(srcXML, domainType(tl), sourceRef))
	if err != nil {
		def.Status, def.Error = "error", classify(err).Error()
		return append(out, def), nil
	}
	d, err := readDomain(tl, dom)
	if err != nil {
		return nil, err
	}
	def.TargetDigest = comparable(d)
	def.Status = map[bool]string{true: "unchanged", false: "copied"}[tgt.exists && comparable(tgt.d) == def.TargetDigest]
	return append(out, def), nil
}

// isBacking reports whether v is a backing image of another volume in the chain.
func isBacking(v *volume, vols []*volume) bool {
	for _, o := range vols {
		if o.backing == v.path {
			return true
		}
	}
	return false
}

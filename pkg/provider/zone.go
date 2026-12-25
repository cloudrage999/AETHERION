package provider

import "context"

// ZoneRRSet is one record set of a DNS zone, with contents in zone-file form (for example
// "10 mail.example.com." for MX, a quoted string for TXT). Names are fully qualified and
// lower-case.
type ZoneRRSet struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
}

// ZoneExport is a zone read from a DNS server for a migration (CAP-MIG-033).
type ZoneExport struct {
	Zone   string      `json:"zone"`
	Source string      `json:"source"` // how it was read, for example "axfr 192.0.2.1:53" or "powerdns api"
	Serial uint32      `json:"serial"`
	RRSets []ZoneRRSet `json:"rrsets"`
	// Skipped lists record types the source holds that the export does not carry (SOA,
	// DNSSEC records, types it cannot render), with counts.
	Skipped map[string]int `json:"skipped,omitempty"`
}

// ZoneSource is implemented by providers that can read a whole zone.
type ZoneSource interface {
	ExportZone(ctx context.Context, cn Connection, zone string) (*ZoneExport, error)
}

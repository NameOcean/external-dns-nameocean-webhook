// Package provider implements an external-dns provider for NameOcean DNS.
package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
	"sigs.k8s.io/external-dns/provider"

	"github.com/NameOcean/external-dns-nameocean-webhook/nameocean"
)

// API is what the provider needs from NameOcean (nameocean.Client in production).
type API interface {
	Zones(ctx context.Context) ([]string, error)
	Records(ctx context.Context, zone string) ([]nameocean.Record, error)
	Create(ctx context.Context, zone string, r nameocean.Record) (nameocean.Record, error)
	Update(ctx context.Context, zone string, existing, r nameocean.Record) (nameocean.Record, error)
	Delete(ctx context.Context, zone string, r nameocean.Record) error
}

// external-dns has no constant for CAA.
const recordTypeCAA = "CAA"

// Types external-dns may manage here.
var supported = map[string]bool{
	endpoint.RecordTypeA:     true,
	endpoint.RecordTypeAAAA:  true,
	endpoint.RecordTypeCNAME: true,
	endpoint.RecordTypeTXT:   true,
	endpoint.RecordTypeMX:    true,
	endpoint.RecordTypeSRV:   true,
	endpoint.RecordTypeNS:    true,
	recordTypeCAA:            true,
}

// NameOcean accepts these TTLs (seconds) only.
var ttls = []struct {
	secs int64
	name string
}{{300, "5m"}, {900, "15m"}, {1800, "30m"}, {3600, "1h"}, {86400, "1d"}}

// DefaultTTL is used when an endpoint sets no TTL.
const DefaultTTL = 300

// Provider manages records in NameOcean DNS zones.
type Provider struct {
	provider.BaseProvider
	api          API
	domainFilter *endpoint.DomainFilter
	dryRun       bool
	log          *slog.Logger
	mu           sync.Mutex
}

// New returns a provider. An empty domain filter manages every zone the API
// key can see.
func New(api API, domainFilter *endpoint.DomainFilter, dryRun bool, log *slog.Logger) *Provider {
	if log == nil {
		log = slog.Default()
	}
	if domainFilter == nil {
		domainFilter = endpoint.NewDomainFilter(nil)
	}
	return &Provider{api: api, domainFilter: domainFilter, dryRun: dryRun, log: log}
}

// GetDomainFilter returns the domain filter external-dns negotiates.
func (p *Provider) GetDomainFilter() endpoint.DomainFilterInterface {
	return p.domainFilter
}

func (p *Provider) zones(ctx context.Context) ([]string, error) {
	all, err := p.api.Zones(ctx)
	if err != nil {
		return nil, err
	}
	var zones []string
	for _, z := range all {
		if p.domainFilter.Match(z) {
			zones = append(zones, z)
		}
	}
	return zones, nil
}

// Records returns the managed record types of every zone the domain filter allows.
func (p *Provider) Records(ctx context.Context) ([]*endpoint.Endpoint, error) {
	zones, err := p.zones(ctx)
	if err != nil {
		return nil, err
	}
	var out []*endpoint.Endpoint
	for _, zone := range zones {
		recs, err := p.api.Records(ctx, zone)
		if err != nil {
			return nil, fmt.Errorf("zone %s: %w", zone, err)
		}
		type key struct{ name, typ string }
		byKey := map[key]*endpoint.Endpoint{}
		var order []key
		for _, r := range recs {
			if !supported[r.Type] || (r.Type == endpoint.RecordTypeNS && r.Hostname == "@") {
				continue
			}
			name := fqdn(r.Hostname, zone)
			k := key{name, r.Type}
			ep, ok := byKey[k]
			if !ok {
				ep = endpoint.NewEndpointWithTTL(name, r.Type, endpoint.TTL(ttlSeconds(r.TTL)))
				byKey[k] = ep
				order = append(order, k)
			}
			ep.Targets = append(ep.Targets, targetOf(r, zone))
			if s := ttlSeconds(r.TTL); s < int64(ep.RecordTTL) {
				ep.RecordTTL = endpoint.TTL(s)
			}
		}
		for _, k := range order {
			sort.Strings(byKey[k].Targets)
			out = append(out, byKey[k])
		}
	}
	return out, nil
}

// AdjustEndpoints rounds TTLs to the values NameOcean accepts, so a TTL it can't
// store does not show up as a change on every sync.
func (p *Provider) AdjustEndpoints(endpoints []*endpoint.Endpoint) ([]*endpoint.Endpoint, error) {
	for _, ep := range endpoints {
		if ep.RecordTTL.IsConfigured() {
			ep.RecordTTL = endpoint.TTL(roundTTL(int64(ep.RecordTTL)).secs)
		}
	}
	return endpoints, nil
}

// ApplyChanges deletes, updates and then creates records. Updates change
// records in place where they can (a CNAME's target, a TTL), so a name keeps
// answering during the change.
func (p *Provider) ApplyChanges(ctx context.Context, changes *plan.Changes) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	zones, err := p.zones(ctx)
	if err != nil {
		return err
	}
	s := &state{p: p, ctx: ctx, zones: zones, records: map[string][]nameocean.Record{}}

	for _, ep := range changes.Delete {
		if err := s.remove(ep, ep.Targets); err != nil {
			return err
		}
	}
	old := map[string]*endpoint.Endpoint{}
	for _, ep := range changes.UpdateOld {
		old[epKey(ep)] = ep
	}
	for _, ep := range changes.UpdateNew {
		if err := s.update(old[epKey(ep)], ep); err != nil {
			return err
		}
	}
	for _, ep := range changes.Create {
		if err := s.add(ep, ep.Targets); err != nil {
			return err
		}
	}
	return nil
}

func epKey(ep *endpoint.Endpoint) string {
	return strings.ToLower(strings.TrimSuffix(ep.DNSName, ".")) + "|" + ep.RecordType + "|" + ep.SetIdentifier
}

// state holds one ApplyChanges call's view of the zones.
type state struct {
	p       *Provider
	ctx     context.Context
	zones   []string
	records map[string][]nameocean.Record
}

func (s *state) zoneFor(name string) (string, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	best := ""
	for _, z := range s.zones {
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(best) {
			best = z
		}
	}
	if best == "" {
		return "", fmt.Errorf("no NameOcean zone (allowed by the domain filter) for %s", name)
	}
	return best, nil
}

func (s *state) zoneRecords(zone string) ([]nameocean.Record, error) {
	if recs, ok := s.records[zone]; ok {
		return recs, nil
	}
	recs, err := s.p.api.Records(s.ctx, zone)
	if err != nil {
		return nil, err
	}
	s.records[zone] = recs
	return recs, nil
}

// find returns the stored record for (name, type, target), if there is one.
func (s *state) find(zone, name, typ, target string) (nameocean.Record, bool, error) {
	recs, err := s.zoneRecords(zone)
	if err != nil {
		return nameocean.Record{}, false, err
	}
	host := hostname(name, zone)
	want := canonical(typ, target, zone)
	for _, r := range recs {
		if r.Type == typ && strings.EqualFold(r.Hostname, host) && targetOf(r, zone) == want {
			return r, true, nil
		}
	}
	return nameocean.Record{}, false, nil
}

func (s *state) forget(zone string, r nameocean.Record) {
	recs := s.records[zone]
	for i := range recs {
		if recs[i].ID == r.ID && recs[i].Type == r.Type {
			s.records[zone] = append(recs[:i], recs[i+1:]...)
			return
		}
	}
}

func (s *state) remove(ep *endpoint.Endpoint, targets []string) error {
	zone, err := s.zoneFor(ep.DNSName)
	if err != nil {
		return err
	}
	for _, t := range targets {
		r, ok, err := s.find(zone, ep.DNSName, ep.RecordType, t)
		if err != nil {
			return err
		}
		if !ok {
			s.p.log.Warn("record to delete is already gone", "name", ep.DNSName, "type", ep.RecordType, "target", t)
			continue
		}
		s.p.log.Info("delete", "name", ep.DNSName, "type", ep.RecordType, "target", t, "dry_run", s.p.dryRun)
		if s.p.dryRun {
			continue
		}
		if err := s.p.api.Delete(s.ctx, zone, r); err != nil {
			return wrap(err, "deleting %s %s %s", ep.RecordType, ep.DNSName, t)
		}
		s.forget(zone, r)
	}
	return nil
}

func (s *state) add(ep *endpoint.Endpoint, targets []string) error {
	zone, err := s.zoneFor(ep.DNSName)
	if err != nil {
		return err
	}
	for _, t := range targets {
		r, err := toRecord(ep.RecordType, hostname(ep.DNSName, zone), t, zone, ep.RecordTTL)
		if err != nil {
			return err
		}
		if _, ok, err := s.find(zone, ep.DNSName, ep.RecordType, t); err != nil {
			return err
		} else if ok {
			continue // already there
		}
		s.p.log.Info("create", "name", ep.DNSName, "type", ep.RecordType, "target", t, "ttl", r.TTL, "dry_run", s.p.dryRun)
		if s.p.dryRun {
			continue
		}
		got, err := s.p.api.Create(s.ctx, zone, r)
		if err != nil {
			return wrap(err, "creating %s %s %s", ep.RecordType, ep.DNSName, t)
		}
		s.records[zone] = append(s.records[zone], got)
	}
	return nil
}

func (s *state) update(old, new *endpoint.Endpoint) error {
	if old == nil {
		return s.add(new, new.Targets)
	}
	zone, err := s.zoneFor(new.DNSName)
	if err != nil {
		return err
	}
	canon := func(ts []string) map[string]string {
		m := map[string]string{}
		for _, t := range ts {
			m[canonical(new.RecordType, t, zone)] = t
		}
		return m
	}
	before, after := canon(old.Targets), canon(new.Targets)
	var removed, added, kept []string
	for c, t := range before {
		if _, ok := after[c]; ok {
			kept = append(kept, t)
		} else {
			removed = append(removed, t)
		}
	}
	for c, t := range after {
		if _, ok := before[c]; !ok {
			added = append(added, t)
		}
	}
	sort.Strings(removed)
	sort.Strings(added)

	// One target replaced by another (always the case for a CNAME): change the record in place.
	if len(removed) == 1 && len(added) == 1 {
		r, ok, err := s.find(zone, old.DNSName, old.RecordType, removed[0])
		if err != nil {
			return err
		}
		if ok {
			want, err := toRecord(new.RecordType, hostname(new.DNSName, zone), added[0], zone, new.RecordTTL)
			if err != nil {
				return err
			}
			s.p.log.Info("update", "name", new.DNSName, "type", new.RecordType, "from", removed[0], "to", added[0], "dry_run", s.p.dryRun)
			if !s.p.dryRun {
				got, err := s.p.api.Update(s.ctx, zone, r, want)
				if err != nil {
					return wrap(err, "updating %s %s", new.RecordType, new.DNSName)
				}
				s.forget(zone, r)
				s.records[zone] = append(s.records[zone], got)
			}
			removed, added = nil, nil
		}
	}
	if err := s.add(new, added); err != nil {
		return err
	}
	if err := s.remove(old, removed); err != nil {
		return err
	}
	// TTL of the records that stay
	if new.RecordTTL.IsConfigured() {
		want := roundTTL(int64(new.RecordTTL)).name
		for _, t := range kept {
			r, ok, err := s.find(zone, new.DNSName, new.RecordType, t)
			if err != nil {
				return err
			}
			if !ok || r.TTL == want {
				continue
			}
			s.p.log.Info("update ttl", "name", new.DNSName, "type", new.RecordType, "target", t, "ttl", want, "dry_run", s.p.dryRun)
			if s.p.dryRun {
				continue
			}
			if _, err := s.p.api.Update(s.ctx, zone, r, nameocean.Record{Type: r.Type, Hostname: r.Hostname, TTL: want}); err != nil {
				return wrap(err, "changing the TTL of %s %s", new.RecordType, new.DNSName)
			}
		}
	}
	return nil
}

// wrap keeps the API error's kind: a temporary one becomes a soft error, which
// the webhook answers with 5xx so external-dns retries.
func wrap(err error, format string, args ...any) error {
	err = fmt.Errorf(format+": %w", append(args, err)...)
	var e *nameocean.Error
	if errors.As(err, &e) && e.Temporary() {
		return provider.NewSoftError(err)
	}
	return err
}

// --- names, targets, TTLs ---------------------------------------------------

func fqdn(host, zone string) string {
	if host == "@" || host == "" {
		return zone
	}
	return strings.ToLower(host) + "." + zone
}

func hostname(name, zone string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == zone {
		return "@"
	}
	return strings.TrimSuffix(name, "."+zone)
}

// apiName is a target name as the API stores it: no trailing dot, "@" for the zone.
func apiName(name, zone string) string {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == zone {
		return "@"
	}
	return name
}

// plainName is a target name as external-dns writes it: full, no trailing dot.
func plainName(name, zone string) string {
	if name == "@" {
		return zone
	}
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func num(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func intp(n int) *int { return &n }

// targetOf is a stored record as an external-dns target.
func targetOf(r nameocean.Record, zone string) string {
	switch r.Type {
	case endpoint.RecordTypeA, endpoint.RecordTypeAAAA:
		if ip, err := netip.ParseAddr(r.IP); err == nil {
			return ip.String()
		}
		return r.IP
	case endpoint.RecordTypeCNAME, endpoint.RecordTypeNS:
		return plainName(r.Target, zone)
	case endpoint.RecordTypeMX:
		return fmt.Sprintf("%d %s", num(r.Priority), plainName(r.Target, zone))
	case endpoint.RecordTypeSRV:
		return fmt.Sprintf("%d %d %d %s", num(r.Priority), num(r.Weight), num(r.Port), plainName(r.Target, zone))
	case recordTypeCAA:
		return fmt.Sprintf("%d %s %q", num(r.Flags), r.Tag, r.Value)
	case endpoint.RecordTypeTXT:
		return strconv.Quote(r.Text)
	}
	return r.Target
}

// canonical is a desired target in the form targetOf produces, for comparison.
func canonical(typ, target, zone string) string {
	r, err := toRecord(typ, "x", target, zone, 0)
	if err != nil {
		return target
	}
	return targetOf(r, zone)
}

// unquote drops one pair of surrounding quotes from a TXT target; NameOcean
// stores TXT text without quotes and rejects quotes inside it.
func unquote(t string) string {
	if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' {
		if u, err := strconv.Unquote(t); err == nil {
			return u
		}
		return t[1 : len(t)-1]
	}
	return t
}

func toRecord(typ, host, target, zone string, ttl endpoint.TTL) (nameocean.Record, error) {
	secs := int64(ttl)
	if !ttl.IsConfigured() {
		secs = DefaultTTL
	}
	r := nameocean.Record{Type: typ, Hostname: host, TTL: roundTTL(secs).name}
	fields := strings.Fields(target)
	bad := func(form string) (nameocean.Record, error) {
		return r, fmt.Errorf("%s target %q: expected %s", typ, target, form)
	}
	atoi := func(s string) (*int, bool) {
		n, err := strconv.Atoi(s)
		return intp(n), err == nil
	}
	var ok bool
	switch typ {
	case endpoint.RecordTypeA, endpoint.RecordTypeAAAA:
		ip, err := netip.ParseAddr(strings.TrimSpace(target))
		if err != nil {
			return bad("an IP address")
		}
		r.IP = ip.String()
	case endpoint.RecordTypeCNAME, endpoint.RecordTypeNS:
		if len(fields) != 1 {
			return bad("a host name")
		}
		r.Target = apiName(fields[0], zone)
	case endpoint.RecordTypeMX:
		if len(fields) != 2 {
			return bad(`"priority host"`)
		}
		if r.Priority, ok = atoi(fields[0]); !ok {
			return bad(`"priority host"`)
		}
		r.Target = apiName(fields[1], zone)
	case endpoint.RecordTypeSRV:
		if len(fields) != 4 {
			return bad(`"priority weight port host"`)
		}
		var ok1, ok2, ok3 bool
		r.Priority, ok1 = atoi(fields[0])
		r.Weight, ok2 = atoi(fields[1])
		r.Port, ok3 = atoi(fields[2])
		if !ok1 || !ok2 || !ok3 {
			return bad(`"priority weight port host"`)
		}
		r.Target = apiName(fields[3], zone)
	case recordTypeCAA:
		parts := strings.SplitN(strings.TrimSpace(target), " ", 3)
		if len(parts) != 3 {
			return bad(`'flags tag "value"'`)
		}
		if r.Flags, ok = atoi(parts[0]); !ok {
			return bad(`'flags tag "value"'`)
		}
		r.Tag = strings.ToLower(parts[1])
		r.Value = unquote(parts[2])
	case endpoint.RecordTypeTXT:
		r.Text = unquote(target)
	default:
		return r, fmt.Errorf("record type %s is not supported", typ)
	}
	return r, nil
}

func roundTTL(secs int64) struct {
	secs int64
	name string
} {
	best := ttls[0]
	for _, t := range ttls[1:] {
		if abs(t.secs-secs) < abs(best.secs-secs) {
			best = t
		}
	}
	return best
}

func ttlSeconds(name string) int64 {
	for _, t := range ttls {
		if t.name == name {
			return t.secs
		}
	}
	return 3600
}

func abs(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

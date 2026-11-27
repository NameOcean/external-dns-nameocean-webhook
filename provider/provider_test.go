package provider

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/pkg/apis/externaldns"
	"sigs.k8s.io/external-dns/plan"
	"sigs.k8s.io/external-dns/provider"
	"sigs.k8s.io/external-dns/provider/webhook"
	webhookapi "sigs.k8s.io/external-dns/provider/webhook/api"

	"github.com/NameOcean/external-dns-nameocean-webhook/nameocean"
)

// fakeAPI keeps records in memory and enforces NameOcean's rules that matter:
// one CNAME per name, no duplicate (name, type, data), no quotes in TXT,
// TTLs from the allowed set.
type fakeAPI struct {
	mu      sync.Mutex
	zones   []string
	recs    map[string][]nameocean.Record
	nextID  int64
	calls   []string
	failNow error
}

func newFake(zones ...string) *fakeAPI {
	return &fakeAPI{zones: zones, recs: map[string][]nameocean.Record{}}
}

func (f *fakeAPI) seed(zone string, rs ...nameocean.Record) {
	for _, r := range rs {
		f.nextID++
		r.ID = f.nextID
		f.recs[zone] = append(f.recs[zone], r)
	}
}

func (f *fakeAPI) Zones(context.Context) ([]string, error) { return f.zones, nil }

func (f *fakeAPI) Records(_ context.Context, zone string) ([]nameocean.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]nameocean.Record(nil), f.recs[zone]...), nil
}

func validTTL(t string) bool {
	switch t {
	case "5m", "15m", "30m", "1h", "1d":
		return true
	}
	return false
}

func same(a, b nameocean.Record) bool {
	return a.Type == b.Type && a.Hostname == b.Hostname && a.IP == b.IP && a.Target == b.Target &&
		a.Text == b.Text && num(a.Priority) == num(b.Priority) && a.Tag == b.Tag && a.Value == b.Value
}

func (f *fakeAPI) check(zone string, r nameocean.Record, skipID int64) error {
	if !validTTL(r.TTL) {
		return &nameocean.Error{Status: 400, Message: "bad ttl " + r.TTL}
	}
	if strings.Contains(r.Text, `"`) {
		return &nameocean.Error{Status: 400, Message: "Record must not contain any quotes."}
	}
	for _, ex := range f.recs[zone] {
		if ex.ID == skipID {
			continue
		}
		if r.Type == "CNAME" && ex.Type == "CNAME" && ex.Hostname == r.Hostname {
			return &nameocean.Error{Status: 400, Message: "The fields zone, hostname must make a unique set."}
		}
		if same(ex, r) {
			return &nameocean.Error{Status: 400, Message: "This record already exists."}
		}
	}
	return nil
}

func (f *fakeAPI) Create(_ context.Context, zone string, r nameocean.Record) (nameocean.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "create "+r.Type+" "+r.Hostname)
	if f.failNow != nil {
		return r, f.failNow
	}
	if err := f.check(zone, r, 0); err != nil {
		return r, err
	}
	f.nextID++
	r.ID = f.nextID
	f.recs[zone] = append(f.recs[zone], r)
	return r, nil
}

func (f *fakeAPI) Update(_ context.Context, zone string, ex, r nameocean.Record) (nameocean.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "update "+ex.Type+" "+ex.Hostname)
	for i, cur := range f.recs[zone] {
		if cur.ID != ex.ID {
			continue
		}
		merged := cur
		if r.TTL != "" {
			merged.TTL = r.TTL
		}
		if r.IP != "" {
			merged.IP = r.IP
		}
		if r.Target != "" {
			merged.Target = r.Target
		}
		if r.Text != "" {
			merged.Text = r.Text
		}
		if r.Priority != nil {
			merged.Priority = r.Priority
		}
		if err := f.check(zone, merged, cur.ID); err != nil {
			return r, err
		}
		f.recs[zone][i] = merged
		return merged, nil
	}
	return r, &nameocean.Error{Status: 404, Message: "no such record"}
}

func (f *fakeAPI) Delete(_ context.Context, zone string, r nameocean.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "delete "+r.Type+" "+r.Hostname)
	for i, cur := range f.recs[zone] {
		if cur.ID == r.ID {
			f.recs[zone] = append(f.recs[zone][:i], f.recs[zone][i+1:]...)
			return nil
		}
	}
	return nil
}

func ip(n int) *int { return &n }

func byName(eps []*endpoint.Endpoint) map[string]*endpoint.Endpoint {
	m := map[string]*endpoint.Endpoint{}
	for _, ep := range eps {
		m[ep.DNSName+" "+ep.RecordType] = ep
	}
	return m
}

func TestRecords(t *testing.T) {
	f := newFake("example.com", "other.org")
	f.seed("example.com",
		nameocean.Record{Type: "A", Hostname: "@", IP: "192.0.2.2", TTL: "1h"},
		nameocean.Record{Type: "A", Hostname: "@", IP: "192.0.2.1", TTL: "5m"},
		nameocean.Record{Type: "CNAME", Hostname: "www", Target: "@", TTL: "1h"},
		nameocean.Record{Type: "MX", Hostname: "@", Target: "mx.example.net", Priority: ip(10), TTL: "1d"},
		nameocean.Record{Type: "TXT", Hostname: "a-www", Text: "heritage=external-dns,external-dns/owner=default", TTL: "5m"},
		nameocean.Record{Type: "CAA", Hostname: "@", Flags: ip(0), Tag: "issue", Value: "letsencrypt.org", TTL: "1h"},
		nameocean.Record{Type: "SRV", Hostname: "_sip._tcp", Target: "sip.example.com", Priority: ip(1), Weight: ip(5), Port: ip(5060), TTL: "1h"},
		nameocean.Record{Type: "NS", Hostname: "@", Target: "ns1.nameocean.net", TTL: "1d"},
		nameocean.Record{Type: "NS", Hostname: "lab", Target: "ns.lab.example.net", TTL: "1h"},
		nameocean.Record{Type: "ALIAS", Hostname: "@", Target: "lb.example.net", TTL: "5m"},
		nameocean.Record{Type: "REDIRECT", Hostname: "old", Target: "https://example.com/"},
	)
	f.seed("other.org", nameocean.Record{Type: "A", Hostname: "@", IP: "192.0.2.9", TTL: "1h"})

	p := New(f, endpoint.NewDomainFilter([]string{"example.com"}), false, nil)
	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := byName(eps)
	if len(eps) != 7 {
		t.Fatalf("got %d endpoints, want 7: %v", len(eps), eps)
	}
	if a := m["example.com A"]; a == nil || strings.Join(a.Targets, ",") != "192.0.2.1,192.0.2.2" || a.RecordTTL != 300 {
		t.Errorf("A: %v", a)
	}
	if c := m["www.example.com CNAME"]; c == nil || c.Targets[0] != "example.com" {
		t.Errorf("CNAME: %v", c)
	}
	if mx := m["example.com MX"]; mx == nil || mx.Targets[0] != "10 mx.example.net" || mx.RecordTTL != 86400 {
		t.Errorf("MX: %v", mx)
	}
	if x := m["a-www.example.com TXT"]; x == nil || x.Targets[0] != `"heritage=external-dns,external-dns/owner=default"` {
		t.Errorf("TXT: %v", x)
	}
	if c := m["example.com CAA"]; c == nil || c.Targets[0] != `0 issue "letsencrypt.org"` {
		t.Errorf("CAA: %v", c)
	}
	if s := m["_sip._tcp.example.com SRV"]; s == nil || s.Targets[0] != "1 5 5060 sip.example.com" {
		t.Errorf("SRV: %v", s)
	}
	if _, ok := m["example.com NS"]; ok {
		t.Error("apex NS should not be listed")
	}
	if n := m["lab.example.com NS"]; n == nil {
		t.Error("delegation NS missing")
	}
	if _, ok := m["other.org A"]; ok {
		t.Error("other.org is outside the domain filter")
	}
}

func TestCreateUpdateDelete(t *testing.T) {
	f := newFake("example.com")
	p := New(f, nil, false, nil)
	ctx := context.Background()

	// create: two A targets, the TXT registry record (quoted), a CNAME with a 10 minute TTL
	err := p.ApplyChanges(ctx, &plan.Changes{Create: []*endpoint.Endpoint{
		endpoint.NewEndpointWithTTL("app.example.com", "A", 0, "192.0.2.10", "192.0.2.11"),
		endpoint.NewEndpoint("a-app.example.com", "TXT", `"heritage=external-dns,external-dns/owner=default,external-dns/resource=service/default/app"`),
		endpoint.NewEndpointWithTTL("web.example.com", "CNAME", 600, "app.example.com"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	recs := f.recs["example.com"]
	if len(recs) != 4 {
		t.Fatalf("records: %+v", recs)
	}
	for _, r := range recs {
		switch r.Type {
		case "A":
			if r.TTL != "5m" {
				t.Errorf("default TTL: %+v", r)
			}
		case "TXT":
			if strings.Contains(r.Text, `"`) || !strings.HasPrefix(r.Text, "heritage=") {
				t.Errorf("TXT stored with quotes: %q", r.Text)
			}
		case "CNAME":
			if r.Target != "app.example.com" || r.TTL != "5m" {
				t.Errorf("CNAME: %+v", r)
			}
		}
	}
	cnameID := recs[3].ID

	// read back what we wrote: nothing should look different
	eps, _ := p.Records(ctx)
	m := byName(eps)
	if m["a-app.example.com TXT"].Targets[0] != `"heritage=external-dns,external-dns/owner=default,external-dns/resource=service/default/app"` {
		t.Errorf("TXT round trip: %v", m["a-app.example.com TXT"])
	}

	// update: CNAME target (in place, same record), A set (one out, one in), TTL of the kept one
	f.calls = nil
	err = p.ApplyChanges(ctx, &plan.Changes{
		UpdateOld: []*endpoint.Endpoint{
			endpoint.NewEndpointWithTTL("web.example.com", "CNAME", 300, "app.example.com"),
			endpoint.NewEndpointWithTTL("app.example.com", "A", 300, "192.0.2.10", "192.0.2.11"),
		},
		UpdateNew: []*endpoint.Endpoint{
			endpoint.NewEndpointWithTTL("web.example.com", "CNAME", 300, "lb.example.net"),
			endpoint.NewEndpointWithTTL("app.example.com", "A", 3600, "192.0.2.11", "192.0.2.12"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var cname nameocean.Record
	var as []string
	for _, r := range f.recs["example.com"] {
		if r.Type == "CNAME" {
			cname = r
		}
		if r.Type == "A" {
			as = append(as, r.IP+"/"+r.TTL)
		}
	}
	if cname.ID != cnameID || cname.Target != "lb.example.net" {
		t.Errorf("CNAME not changed in place: %+v", cname)
	}
	sort.Strings(as)
	if strings.Join(as, " ") != "192.0.2.11/1h 192.0.2.12/1h" {
		t.Errorf("A after update: %v (calls %v)", as, f.calls)
	}

	// delete everything
	err = p.ApplyChanges(ctx, &plan.Changes{Delete: []*endpoint.Endpoint{
		endpoint.NewEndpoint("app.example.com", "A", "192.0.2.11", "192.0.2.12"),
		endpoint.NewEndpoint("a-app.example.com", "TXT", `"heritage=external-dns,external-dns/owner=default,external-dns/resource=service/default/app"`),
		endpoint.NewEndpoint("web.example.com", "CNAME", "lb.example.net"),
	}})
	if err != nil || len(f.recs["example.com"]) != 0 {
		t.Fatalf("after delete: %v %+v", err, f.recs["example.com"])
	}
}

func TestOutsideZonesAndErrors(t *testing.T) {
	f := newFake("example.com")
	p := New(f, nil, false, nil)
	ctx := context.Background()
	err := p.ApplyChanges(ctx, &plan.Changes{Create: []*endpoint.Endpoint{endpoint.NewEndpoint("x.other.org", "A", "192.0.2.1")}})
	if err == nil || !strings.Contains(err.Error(), "no NameOcean zone") {
		t.Errorf("other zone: %v", err)
	}
	f.failNow = &nameocean.Error{Status: 503, Message: "busy"}
	err = p.ApplyChanges(ctx, &plan.Changes{Create: []*endpoint.Endpoint{endpoint.NewEndpoint("x.example.com", "A", "192.0.2.1")}})
	if !errors.Is(err, provider.SoftError) {
		t.Errorf("a 503 should be a soft error: %v", err)
	}
	f.failNow = &nameocean.Error{Status: 400, Message: "bad"}
	err = p.ApplyChanges(ctx, &plan.Changes{Create: []*endpoint.Endpoint{endpoint.NewEndpoint("x.example.com", "A", "192.0.2.1")}})
	if err == nil || errors.Is(err, provider.SoftError) {
		t.Errorf("a 400 should be a hard error: %v", err)
	}
}

func TestDryRun(t *testing.T) {
	f := newFake("example.com")
	p := New(f, nil, true, nil)
	if err := p.ApplyChanges(context.Background(), &plan.Changes{Create: []*endpoint.Endpoint{endpoint.NewEndpoint("x.example.com", "A", "192.0.2.1")}}); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Errorf("dry run wrote: %v", f.calls)
	}
}

func TestAdjustEndpointsTTL(t *testing.T) {
	p := New(newFake("example.com"), nil, false, nil)
	eps, _ := p.AdjustEndpoints([]*endpoint.Endpoint{
		endpoint.NewEndpointWithTTL("a.example.com", "A", 60, "192.0.2.1"),
		endpoint.NewEndpointWithTTL("b.example.com", "A", 600, "192.0.2.1"),
		endpoint.NewEndpointWithTTL("c.example.com", "A", 7200, "192.0.2.1"),
		endpoint.NewEndpoint("d.example.com", "A", "192.0.2.1"),
	})
	want := []endpoint.TTL{300, 300, 3600, 0}
	for i, ep := range eps {
		if ep.RecordTTL != want[i] {
			t.Errorf("%s: TTL %d, want %d", ep.DNSName, ep.RecordTTL, want[i])
		}
	}
}

// TestThroughWebhook runs external-dns's own webhook client against our provider
// behind the webhook HTTP handlers, so the JSON contract is checked too.
func TestThroughWebhook(t *testing.T) {
	f := newFake("example.com")
	f.seed("example.com", nameocean.Record{Type: "A", Hostname: "old", IP: "192.0.2.5", TTL: "1h"})
	srv := webhookapi.WebhookServer{Provider: New(f, endpoint.NewDomainFilter([]string{"example.com"}), false, nil)}
	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.NegotiateHandler)
	mux.HandleFunc(webhookapi.UrlRecords, srv.RecordsHandler)
	mux.HandleFunc(webhookapi.UrlAdjustEndpoints, srv.AdjustEndpointsHandler)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx := context.Background()
	client, err := webhook.New(ctx, &externaldns.Config{
		WebhookProviderURL:          ts.URL,
		WebhookProviderReadTimeout:  5 * time.Second,
		WebhookProviderWriteTimeout: 5 * time.Second,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	eps, err := client.Records(ctx)
	if err != nil || len(eps) != 1 || eps[0].DNSName != "old.example.com" {
		t.Fatalf("records: %v %v", err, eps)
	}
	adj, err := client.AdjustEndpoints([]*endpoint.Endpoint{endpoint.NewEndpointWithTTL("new.example.com", "A", 120, "192.0.2.6")})
	if err != nil || adj[0].RecordTTL != 300 {
		t.Fatalf("adjust: %v %v", err, adj)
	}
	err = client.ApplyChanges(ctx, &plan.Changes{
		Create: adj,
		Delete: []*endpoint.Endpoint{endpoint.NewEndpoint("old.example.com", "A", "192.0.2.5")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if recs := f.recs["example.com"]; len(recs) != 1 || recs[0].Hostname != "new" || recs[0].IP != "192.0.2.6" {
		t.Fatalf("after apply: %+v", recs)
	}
	if !client.GetDomainFilter().Match("x.example.com") || client.GetDomainFilter().Match("x.other.org") {
		t.Error("negotiated domain filter")
	}
}

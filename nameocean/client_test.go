package nameocean

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClient(t *testing.T) {
	var gotAuth, gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/dns":
			_, _ = w.Write([]byte(`{"zones":[{"name":"Example.com","serial":1}]}`))
		case "GET /api/v1/dns/example.com/records":
			_, _ = w.Write([]byte(`{"zone":"example.com","records":[{"id":3,"type":"TXT","hostname":"x","text":"v","ttl":"5m"}]}`))
		case "POST /api/v1/dns/example.com/records":
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			b, _ := json.Marshal(in)
			gotBody = string(b)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":4,"type":"A","hostname":"a","ip":"192.0.2.1","ttl":"5m"}`))
		case "DELETE /api/v1/dns/example.com/records/TXT/3":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"No TXT record with id 3","code":"not_found"}`))
		case "DELETE /api/v1/dns/example.com/records/A/4":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream","code":"bad_gateway"}`))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer ts.Close()
	c := New("k", ts.URL+"/api/v1/")
	ctx := context.Background()

	zones, err := c.Zones(ctx)
	if err != nil || len(zones) != 1 || zones[0] != "example.com" || gotAuth != "Bearer k" {
		t.Fatalf("zones: %v %v auth=%q", zones, err, gotAuth)
	}
	recs, err := c.Records(ctx, "example.com")
	if err != nil || len(recs) != 1 || recs[0].Text != "v" {
		t.Fatalf("records: %v %v", recs, err)
	}
	got, err := c.Create(ctx, "example.com", Record{ID: 99, Type: "A", Hostname: "a", IP: "192.0.2.1", TTL: "5m"})
	if err != nil || got.ID != 4 || gotBody != `{"hostname":"a","ip":"192.0.2.1","ttl":"5m","type":"A"}` {
		t.Fatalf("create: %v %+v body=%s", err, got, gotBody)
	}
	if err := c.Delete(ctx, "example.com", recs[0]); err != nil {
		t.Errorf("a 404 on delete is fine: %v", err)
	}
	err = c.Delete(ctx, "example.com", got)
	var e *Error
	if !errors.As(err, &e) || !e.Temporary() || e.Message != "upstream" {
		t.Errorf("502: %v", err)
	}
}

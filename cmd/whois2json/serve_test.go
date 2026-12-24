package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/7c/whois2json-go/v3/lookup"
)

func newTestServer(t *testing.T) (*apiServer, *http.ServeMux) {
	t.Helper()
	if err := lookup.Init(""); err != nil {
		t.Fatalf("lookup.Init: %v", err)
	}
	dc := &DiskCache{Dir: t.TempDir(), TTLSec: 3600}
	s := &apiServer{cache: dc, startedAt: time.Now()}
	return s, s.routes()
}

func TestServeHealthAndMetrics(t *testing.T) {
	_, mux := newTestServer(t)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health status=%d body=%s", rec.Code, rec.Body.String())
	}
	var h map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if h["status"] != "ok" || h["cache"] != true {
		t.Fatalf("unexpected /health: %v", h)
	}

	mrec := httptest.NewRecorder()
	mux.ServeHTTP(mrec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mrec.Code != http.StatusOK || !strings.Contains(mrec.Body.String(), "whois2json_requests_total") {
		t.Fatalf("unexpected /metrics: %d %s", mrec.Code, mrec.Body.String())
	}
}

func TestServeTLD(t *testing.T) {
	_, mux := newTestServer(t)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tld/de", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /tld/de status=%d", rec.Code)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["supported"] != true || body["mode"] != "whois-only" {
		t.Fatalf("unexpected /tld/de: %v", body)
	}

	nf := httptest.NewRecorder()
	mux.ServeHTTP(nf, httptest.NewRequest(http.MethodGet, "/tld/notarealtldxyz", nil))
	if nf.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown tld, got %d", nf.Code)
	}
}

func TestServeLookupDryAndBatch(t *testing.T) {
	_, mux := newTestServer(t)

	// GET /lookup?q=nic.de&dry=1
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/lookup?q=nic.de&dry=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /lookup dry status=%d", rec.Code)
	}
	var plan map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &plan)
	if plan["domain"] != "nic.de" || plan["source"] != "whois" {
		t.Fatalf("unexpected plan: %v", plan)
	}

	// POST /lookup batch with concurrency + only filter
	payload := `{"queries":["nic.shop","nic.de","8.8.8.8","AS15169"],"concurrency":4,"only":"whois,ip","dry":true}`
	brec := httptest.NewRecorder()
	mux.ServeHTTP(brec, httptest.NewRequest(http.MethodPost, "/lookup", bytes.NewBufferString(payload)))
	if brec.Code != http.StatusOK {
		t.Fatalf("POST /lookup status=%d body=%s", brec.Code, brec.Body.String())
	}
	var bresp map[string]any
	_ = json.Unmarshal(brec.Body.Bytes(), &bresp)
	if bresp["total"] != float64(4) || bresp["count"] != float64(2) {
		t.Fatalf("unexpected batch response: %v", bresp)
	}
}

func TestServeCacheHitAndExpiring(t *testing.T) {
	s, mux := newTestServer(t)

	// Pre-seed disk cache to verify zero-network cache hit + expiring annotation
	expDate := time.Now().UTC().Add(10 * 24 * time.Hour).Format(time.RFC3339)
	s.cache.Set("cached-example.com", "", false, false, map[string]any{
		"domain":     "cached-example.com",
		"tld":        "com",
		"outcome":    "registered",
		"expiration": expDate,
		"source":     "rdap",
	})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/lookup?q=cached-example.com&expiring=30", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /lookup cached status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["domain"] != "cached-example.com" || out["expiringSoon"] != true {
		t.Fatalf("expected cache hit + expiringSoon=true, got: %v", out)
	}
	if s.cacheHits.Load() != 1 {
		t.Fatalf("expected cacheHits=1, got %d", s.cacheHits.Load())
	}
}

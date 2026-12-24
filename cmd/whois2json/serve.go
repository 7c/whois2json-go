package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/7c/whois2json-go/v3/engine"
	"github.com/7c/whois2json-go/v3/format"
	"github.com/7c/whois2json-go/v3/lookup"
)

type apiServer struct {
	cache     *DiskCache
	startedAt time.Time
	reqTotal  atomic.Int64
	cacheHits atomic.Int64
	errTotal  atomic.Int64
}

type batchLookupReq struct {
	Queries     []string `json:"queries"`
	Concurrency int      `json:"concurrency"`
	Server      string   `json:"server"`
	Only        string   `json:"only"`
	Expiring    *int     `json:"expiring"`
	Verify      bool     `json:"verify"`
	Raw         bool     `json:"raw"`
	Dry         bool     `json:"dry"`
}

func runServe(argv []string) {
	fs := flag.NewFlagSet("whois2json serve", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "HTTP listen address (e.g. :8080 or 127.0.0.1:8080)")
	dataDir := fs.String("data", "", "path to data/ dir (default: embedded)")
	cacheDir := fs.String("cache", "", "on-disk shared JSON cache directory")
	cacheTTL := fs.Int64("cache-ttl", 3600, "cache TTL in seconds")
	timeoutMs := fs.Int("timeout", 15000, "per-query network timeout in ms (500..120000)")
	proxyFlag := fs.String("proxy", "", "route RDAP & WHOIS via socks4/socks4a/socks5/socks5h/http/https proxy")
	_ = fs.Parse(argv)

	if *timeoutMs < 500 || *timeoutMs > 120000 {
		fmt.Fprintf(os.Stderr, "Invalid --timeout value: %d (must be 500..120000)\n", *timeoutMs)
		os.Exit(2)
	}
	if *cacheTTL < 1 {
		fmt.Fprintf(os.Stderr, "Invalid --cache-ttl value: %d (must be >= 1)\n", *cacheTTL)
		os.Exit(2)
	}
	if strings.TrimSpace(*proxyFlag) != "" {
		if err := lookup.SetProxy(*proxyFlag); err != nil {
			fmt.Fprintf(os.Stderr, "Invalid --proxy value: %v\n", err)
			os.Exit(2)
		}
	}
	lookup.SetTimeout(time.Duration(*timeoutMs) * time.Millisecond)
	if err := lookup.Init(*dataDir); err != nil {
		fmt.Fprintln(os.Stderr, "init:", err)
		os.Exit(2)
	}

	var dc *DiskCache
	if strings.TrimSpace(*cacheDir) != "" {
		dc = &DiskCache{Dir: strings.TrimSpace(*cacheDir), TTLSec: *cacheTTL}
	}
	srv := &apiServer{cache: dc, startedAt: time.Now()}
	mux := srv.routes()

	noColor := os.Getenv("NO_COLOR") != ""
	c := func(code, s string) string {
		if noColor {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	fmt.Fprintf(os.Stderr, "%s listening on %s (timeout=%dms, cache=%s)\n",
		c("1;36", "whois2json serve"),
		c("1;32", *listen),
		*timeoutMs,
		func() string {
			if dc != nil {
				return fmt.Sprintf("%s (ttl=%ds)", dc.Dir, dc.TTLSec)
			}
			return "disabled"
		}(),
	)
	fmt.Fprintf(os.Stderr, "  endpoints: %s  %s  %s  %s  %s\n",
		c("36", "GET /health"),
		c("36", "GET /lookup?q=..."),
		c("36", "POST /lookup"),
		c("36", "GET /tld/{tld}"),
		c("36", "GET /metrics"),
	)

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := httpSrv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "serve error:", err)
		os.Exit(1)
	}
}

func (s *apiServer) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/tld/", s.handleTLD)
	mux.HandleFunc("/lookup", s.handleLookup)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body + "\n"))
}

func (s *apiServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{
		"status":    "ok",
		"version":   "3.4.0",
		"uptimeSec": int64(time.Since(s.startedAt).Seconds()),
		"cache":     s.cache != nil,
	}
	writeJSON(w, http.StatusOK, format.FormatOutput([]any{out}, "json", false))
}

func (s *apiServer) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP whois2json_requests_total Total lookup requests processed.\n# TYPE whois2json_requests_total counter\nwhois2json_requests_total %d\n", s.reqTotal.Load())
	fmt.Fprintf(w, "# HELP whois2json_cache_hits_total Total disk cache hits.\n# TYPE whois2json_cache_hits_total counter\nwhois2json_cache_hits_total %d\n", s.cacheHits.Load())
	fmt.Fprintf(w, "# HELP whois2json_errors_total Total failed lookup queries.\n# TYPE whois2json_errors_total counter\nwhois2json_errors_total %d\n", s.errTotal.Load())
	fmt.Fprintf(w, "# HELP whois2json_uptime_seconds Server uptime in seconds.\n# TYPE whois2json_uptime_seconds gauge\nwhois2json_uptime_seconds %d\n", int64(time.Since(s.startedAt).Seconds()))
}

func (s *apiServer) handleTLD(w http.ResponseWriter, r *http.Request) {
	tld := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/tld/")), "."))
	if tld == "" || strings.Contains(tld, "/") {
		writeJSON(w, http.StatusBadRequest, `{"error":"missing or invalid tld"}`)
		return
	}
	rec, ok := lookup.TLDRecord(tld)
	if !ok {
		writeJSON(w, http.StatusNotFound, fmt.Sprintf(`{"error":"unknown TLD: %s"}`, tld))
		return
	}
	rdapSrvs, _ := rec["rdapServers"].([]string)
	hasRdap := len(rdapSrvs) > 0
	hasRule := engine.HasRule(tld)
	mode := "unsupported"
	if hasRdap && hasRule {
		mode = "rdap+whois"
	} else if hasRdap {
		mode = "rdap"
	} else if hasRule {
		mode = "whois-only"
	}
	rec["tld"] = tld
	rec["supported"] = hasRdap || hasRule
	rec["mode"] = mode
	writeJSON(w, http.StatusOK, format.FormatOutput([]any{rec}, "json", false))
}

func (s *apiServer) evalOne(q, server string, dry, raw, doVerify bool, expiringDays *int) (map[string]any, bool, bool) {
	s.reqTotal.Add(1)
	if dry {
		return lookup.Plan(q), false, false
	}
	now := time.Now().UTC()
	if cached, ok := s.cache.Get(q, server, raw, doVerify); ok {
		s.cacheHits.Add(1)
		expHit := false
		if expiringDays != nil {
			expHit = applyExpiring(cached, *expiringDays, now)
		}
		return cached, false, expHit
	}
	nowISO := now.Format("2006-01-02T15:04:05.000Z07:00")
	var rec map[string]any
	var err error
	host := lookup.HostFromQuery(q)
	switch lookup.QueryType(host) {
	case "ip":
		rec, err = lookup.PerformIP(host)
	case "asn":
		rec, err = lookup.PerformASN(host)
	default:
		dom, ok := lookup.RegistrableDomain(host)
		if !ok {
			err = fmt.Errorf("invalid domain: %s", q)
		} else if server != "" {
			rec, err = lookup.PerformServer(dom, server)
		} else {
			rec, err = lookup.Perform(dom)
		}
		if err == nil && doVerify {
			rec["verify"] = lookup.Verify(dom, fmt.Sprint(rec["outcome"]))
		}
	}
	if err != nil {
		s.errTotal.Add(1)
		return map[string]any{"query": q, "error": err.Error()}, true, false
	}
	if !raw {
		delete(rec, "raw")
	}
	rec["time"] = nowISO
	if rec["outcome"] != "error" {
		s.cache.Set(q, server, raw, doVerify, rec)
	}
	expHit := false
	if expiringDays != nil {
		expHit = applyExpiring(rec, *expiringDays, now)
	}
	return rec, false, expHit
}

func (s *apiServer) handleLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		qp := r.URL.Query()
		qRaw := strings.TrimSpace(qp.Get("q"))
		if qRaw == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"missing query parameter q"}`)
			return
		}
		queries := []string{}
		for _, part := range strings.Split(qRaw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				queries = append(queries, p)
			}
		}
		dry := qp.Get("dry") == "1" || qp.Get("dry") == "true"
		raw := qp.Get("raw") == "1" || qp.Get("raw") == "true"
		doVerify := qp.Get("verify") == "1" || qp.Get("verify") == "true"
		srv := strings.TrimSpace(qp.Get("server"))
		var expPtr *int
		if es := strings.TrimSpace(qp.Get("expiring")); es != "" {
			n, err := strconv.Atoi(es)
			if err != nil || n < 0 {
				writeJSON(w, http.StatusBadRequest, `{"error":"invalid expiring parameter (must be integer >= 0)"}`)
				return
			}
			expPtr = &n
		}
		rows := make([]any, 0, len(queries))
		for _, q := range queries {
			rec, _, _ := s.evalOne(q, srv, dry, raw, doVerify, expPtr)
			rows = append(rows, rec)
		}
		writeJSON(w, http.StatusOK, format.FormatOutput(rows, "json", false))
		return
	}

	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, `{"error":"use GET or POST"}`)
		return
	}

	var req batchLookupReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, fmt.Sprintf(`{"error":"invalid JSON body: %s"}`, err.Error()))
		return
	}
	if len(req.Queries) == 0 {
		writeJSON(w, http.StatusBadRequest, `{"error":"queries array is empty"}`)
		return
	}
	if len(req.Queries) > 500 {
		writeJSON(w, http.StatusBadRequest, `{"error":"at most 500 queries per batch"}`)
		return
	}
	conc := req.Concurrency
	if conc < 1 {
		conc = 1
	}
	if conc > 32 {
		conc = 32
	}
	onlySet := map[string]bool{}
	for _, tok := range strings.Split(req.Only, ",") {
		if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
			onlySet[t] = true
		}
	}

	started := time.Now()
	all := make([]map[string]any, len(req.Queries))
	var errs, expHits atomic.Int64
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for idx, q := range req.Queries {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, query string) {
			defer wg.Done()
			defer func() { <-sem }()
			rec, isErr, expHit := s.evalOne(query, req.Server, req.Dry, req.Raw, req.Verify, req.Expiring)
			all[i] = rec
			if isErr {
				errs.Add(1)
			}
			if expHit {
				expHits.Add(1)
			}
		}(idx, q)
	}
	wg.Wait()

	filtered := make([]any, 0, len(all))
	for _, m := range all {
		if matchesOnly(m, onlySet) {
			filtered = append(filtered, m)
		}
	}
	resp := map[string]any{
		"count":   len(filtered),
		"total":   len(all),
		"errors":  errs.Load(),
		"ms":      time.Since(started).Milliseconds(),
		"results": filtered,
	}
	if req.Expiring != nil {
		resp["expiringHits"] = expHits.Load()
	}
	writeJSON(w, http.StatusOK, format.FormatOutput([]any{resp}, "json", false))
}

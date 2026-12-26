// Package lookup wires the Go engine + RDAP mapper to real network clients:
// RDAP-first (HTTPS) with a classic-WHOIS (TCP/43) fallback, mirroring the TS
// Whois.perform dispatch across domains, IPv4/IPv6 networks, and ASNs.
package lookup

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	wsw "github.com/7c/whoisserver-world-go"
	"github.com/7c/whois2json-go/v3/dataset"
	"github.com/7c/whois2json-go/v3/engine"
	"github.com/7c/whois2json-go/v3/rdap"
)

// TLD data (registrable-domain reduction + whois/rdap servers) comes from the
// self-contained whoisserver-world-go package — the same source the TS side uses
// via the npm whoisserver-world package. Only the engine RULES are ours.

// Init loads the compiled rules + canonical status codes. dataDir == "" uses the
// rules bundle embedded in the binary (self-contained); a non-empty dataDir loads
// rules.generated.json from there instead (the --data override). TLD data is
// always the whoisserver-world-go package (not affected by --data).
func Init(dataDir string) error {
	rulesJSON := dataset.RulesJSON
	if dataDir != "" {
		var err error
		if rulesJSON, err = os.ReadFile(filepath.Join(dataDir, "rules.generated.json")); err != nil {
			return err
		}
	}
	if err := engine.LoadRulesBytes(rulesJSON); err != nil {
		return err
	}
	return rdap.LoadCanonicalBytes(rulesJSON)
}

func extractTLD(domain string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSuffix(domain, ".")), ".")
	return parts[len(parts)-1]
}

// PerformServer forces a specific server (no RDAP↔WHOIS fallback): an http(s)
// URL is treated as an RDAP base, anything else as a classic WHOIS host.
func PerformServer(domain, server string) (map[string]any, error) {
	tld := extractTLD(domain)
	if strings.HasPrefix(server, "http://") || strings.HasPrefix(server, "https://") {
		res, err := rdapLookup(domain, server)
		if err != nil {
			return nil, err
		}
		if res.code == 404 {
			return annotate(notFoundResult(res.obj), domain, tld, server, "rdap"), nil
		}
		if res.code == 429 {
			return annotate(rateLimitedResult(res.rawBody, res.retryAfter), domain, tld, server, "rdap"), nil
		}
		if res.code != 200 {
			return nil, fmt.Errorf("rdap lookup failed (%d) for %s", res.code, domain)
		}
		r := rdap.MapDomain(domain, tld, server, res.obj)
		r["raw"] = rawJSON(res.obj)
		return annotate(r, domain, tld, server, "rdap"), nil
	}
	if !engine.HasRule(tld) {
		return nil, fmt.Errorf("no WHOIS rule for .%s (cannot parse %s)", tld, domain)
	}
	raw, err := whoisLookup(domain, server)
	if err != nil {
		return nil, err
	}
	r, err := engine.Run(domain, tld, server, raw)
	if err != nil {
		return nil, err
	}
	r["raw"] = raw
	return annotate(r, domain, tld, server, "whois"), nil
}

// Perform resolves a domain: RDAP first, classic WHOIS fallback.
func Perform(domain string) (map[string]any, error) {
	tld := extractTLD(domain)
	td, ok := wsw.TldDetails(tld)
	if !ok {
		return nil, fmt.Errorf("unknown tld: %s", tld)
	}

	// 0) Per-suffix / delegated sub-registry override (rules/overrides.yaml, e.g. .ac.uk → whois.ja.net).
	if ov := engine.FindOverride(domain); ov != nil {
		if ov.Unsupported {
			msg := ov.Note
			if msg == "" {
				msg = "unsupported TLD or sub-registry"
			}
			ek := ov.ErrorKind
			if ek == "" {
				ek = "domain"
			}
			return annotate(map[string]any{
				"outcome":   "error",
				"error":     msg,
				"errorKind": ek,
				"raw":       "",
			}, domain, tld, "", "none"), nil
		}
		var ovRateLimited *rdapResp
		if ov.RdapServer != "" {
			res, err := rdapLookup(domain, ov.RdapServer)
			switch {
			case err == nil && res.code == 200:
				r := rdap.MapDomain(domain, tld, ov.RdapServer, res.obj)
				r["raw"] = rawJSON(res.obj)
				return annotate(r, domain, tld, ov.RdapServer, "rdap"), nil
			case err == nil && res.code == 404:
				return annotate(notFoundResult(res.obj), domain, tld, ov.RdapServer, "rdap"), nil
			case err == nil && res.code == 429:
				ovRateLimited = &res
			}
		}
		ruleKey := ov.Rule
		if ruleKey == "" {
			ruleKey = tld
		}
		if ov.WhoisServer != "" && engine.HasRule(ruleKey) {
			raw, err := whoisLookup(domain, ov.WhoisServer)
			if err != nil {
				if ovRateLimited != nil {
					return annotate(rateLimitedResult(ovRateLimited.rawBody, ovRateLimited.retryAfter), domain, tld, ov.RdapServer, "rdap"), nil
				}
				return nil, err
			}
			r, err := engine.Run(domain, ruleKey, ov.WhoisServer, raw)
			if err != nil {
				if ovRateLimited != nil {
					return annotate(rateLimitedResult(ovRateLimited.rawBody, ovRateLimited.retryAfter), domain, tld, ov.RdapServer, "rdap"), nil
				}
				return nil, err
			}
			r["raw"] = raw
			return annotate(r, domain, tld, ov.WhoisServer, "whois"), nil
		}
		if ovRateLimited != nil {
			return annotate(rateLimitedResult(ovRateLimited.rawBody, ovRateLimited.retryAfter), domain, tld, ov.RdapServer, "rdap"), nil
		}
	}

	// 1) RDAP first.
	var rdapRateLimited *rdapResp
	var rdapStubResult map[string]any
	if len(td.RdapServers) > 0 {
		res, err := rdapLookup(domain, td.RdapServers[0])
		switch {
		case err == nil && res.code == 200:
			r := rdap.MapDomain(domain, tld, td.RdapServers[0], res.obj)
			r["raw"] = rawJSON(res.obj)
			annotated := annotate(r, domain, tld, td.RdapServers[0], "rdap")
			if isEmptyRdapStub(annotated) && len(td.WhoisServer) > 0 && engine.HasRule(tld) {
				rdapStubResult = annotated
			} else {
				return annotated, nil
			}
		case err == nil && res.code == 404:
			return annotate(notFoundResult(res.obj), domain, tld, td.RdapServers[0], "rdap"), nil
		case err == nil && res.code == 429:
			rdapRateLimited = &res
		}
		// transient/other → fall through to WHOIS
	}

	// 2) Classic WHOIS fallback.
	if len(td.WhoisServer) > 0 && engine.HasRule(tld) {
		raw, err := whoisLookup(domain, td.WhoisServer[0])
		if err != nil {
			if rdapStubResult != nil {
				return rdapStubResult, nil
			}
			if rdapRateLimited != nil {
				return annotate(rateLimitedResult(rdapRateLimited.rawBody, rdapRateLimited.retryAfter), domain, tld, td.RdapServers[0], "rdap"), nil
			}
			return nil, err
		}
		r, err := engine.Run(domain, tld, td.WhoisServer[0], raw)
		if err != nil {
			if rdapStubResult != nil {
				return rdapStubResult, nil
			}
			if rdapRateLimited != nil {
				return annotate(rateLimitedResult(rdapRateLimited.rawBody, rdapRateLimited.retryAfter), domain, tld, td.RdapServers[0], "rdap"), nil
			}
			return nil, err
		}
		r["raw"] = raw
		return annotate(r, domain, tld, td.WhoisServer[0], "whois"), nil
	}
	if rdapStubResult != nil {
		return rdapStubResult, nil
	}
	if rdapRateLimited != nil {
		return annotate(rateLimitedResult(rdapRateLimited.rawBody, rdapRateLimited.retryAfter), domain, tld, td.RdapServers[0], "rdap"), nil
	}
	return nil, fmt.Errorf("no RDAP/WHOIS support for: %s", domain)
}

func isEmptyRdapStub(r map[string]any) bool {
	if r["outcome"] != "registered" {
		return false
	}
	return r["status"] == nil && r["nameservers"] == nil && r["created"] == nil &&
		r["updated"] == nil && r["expiration"] == nil && r["registrar"] == nil
}

type rdapResp struct {
	obj        map[string]any
	code       int
	rawBody    string
	retryAfter *int
}

var caller429Markers = []string{
	"your ip", "rate limit", "quota", "too many requests from", "client limit", "per-ip", "single ip",
}
var registry429Markers = []string{
	"high volume of requests", "server is busy", "temporarily unavailable", "service unavailable", "overloaded", "try again later",
}

func parseRetryAfterHeader(hdr string) *int {
	s := strings.TrimSpace(hdr)
	if s == "" {
		return nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return &n
}

func collapseWS(s string, maxChars int) string {
	joined := strings.Join(strings.Fields(s), " ")
	runes := []rune(joined)
	if len(runes) > maxChars {
		return string(runes[:maxChars])
	}
	return joined
}

func extract429Detail(rawBody string) string {
	trimmed := strings.TrimSpace(rawBody)
	if trimmed == "" {
		return ""
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err == nil && doc != nil {
		var parts []string
		if t, ok := doc["title"].(string); ok && strings.TrimSpace(t) != "" {
			parts = append(parts, strings.TrimSpace(t))
		}
		if desc, ok := doc["description"].([]any); ok {
			for _, d := range desc {
				if s, ok := d.(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, strings.TrimSpace(s))
				}
			}
		}
		if len(parts) == 0 {
			if notices, ok := doc["notices"].([]any); ok {
				for _, n := range notices {
					nm, ok := n.(map[string]any)
					if !ok {
						continue
					}
					if t, ok := nm["title"].(string); ok && strings.TrimSpace(t) != "" {
						parts = append(parts, strings.TrimSpace(t))
					}
					if desc, ok := nm["description"].([]any); ok {
						for _, d := range desc {
							if s, ok := d.(string); ok && strings.TrimSpace(s) != "" {
								parts = append(parts, strings.TrimSpace(s))
							}
						}
					}
				}
			}
		}
		if len(parts) > 0 {
			return collapseWS(strings.Join(parts, " — "), 200)
		}
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "<!doctype") || strings.HasPrefix(low, "<html") || strings.HasPrefix(low, "<head") {
		return ""
	}
	firstLine := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")[0]
	return collapseWS(firstLine, 200)
}

// rateLimitedResult builds the structured RDAP HTTP 429 error result preserving
// the response body, Retry-After seconds, and caller vs registry attribution.
func rateLimitedResult(rawBody string, retryAfter *int) map[string]any {
	detail := extract429Detail(rawBody)
	check := detail
	if check == "" {
		check = rawBody
	}
	low := strings.ToLower(check)
	errorKind := "caller"
	isCaller := false
	for _, m := range caller429Markers {
		if strings.Contains(low, m) {
			isCaller = true
			break
		}
	}
	if !isCaller {
		for _, m := range registry429Markers {
			if strings.Contains(low, m) {
				errorKind = "registry"
				break
			}
		}
	}
	msg := "rate limited (HTTP 429)"
	if detail != "" {
		if errorKind == "registry" {
			msg = "registry busy (HTTP 429): " + detail
		} else {
			msg = "rate limited (HTTP 429): " + detail
		}
	}
	raw := `{"status":429}`
	if strings.TrimSpace(rawBody) != "" {
		raw = rawBody
	}
	out := map[string]any{
		"outcome":   "error",
		"error":     msg,
		"errorKind": errorKind,
		"raw":       raw,
	}
	if retryAfter != nil {
		out["retryAfter"] = *retryAfter
	}
	return out
}

// freeResult is the RDAP-404 "available" result; carries the same raw marker the
// TS CLI uses. The CLI drops "raw" unless --raw is set.
func freeResult() map[string]any {
	return map[string]any{"outcome": "free", "raw": `{"notFound":true}`}
}

// notFoundResult classifies an RDAP HTTP 404 response: returns "reserved" when
// the 404 JSON body carries blocked/reserved notices (e.g. GlobalBlock), else "free".
func notFoundResult(obj map[string]any) map[string]any {
	if rdap.IsBlockedRdap404(obj) {
		return map[string]any{"outcome": "reserved", "raw": rawJSON(obj)}
	}
	return freeResult()
}

// rawJSON re-serializes a parsed RDAP object for the "raw" field (a string, as TS).
func rawJSON(obj map[string]any) string {
	if b, err := json.Marshal(obj); err == nil {
		return string(b)
	}
	return ""
}

func annotate(r map[string]any, domain, tld, server, source string) map[string]any {
	r["domain"] = domain
	r["tld"] = tld
	r["whoisServer"] = server
	r["source"] = source
	return r
}

/* ----------------------------- network clients ----------------------------- */

var networkTimeout = 15 * time.Second

// SetTimeout configures the per-query network timeout used for both WHOIS TCP and RDAP HTTP.
func SetTimeout(d time.Duration) {
	if d > 0 {
		networkTimeout = d
	}
}

func whoisLookup(domain, server string) (string, error) {
	dialTimeout := networkTimeout
	if dialTimeout > 10*time.Second {
		dialTimeout = 10 * time.Second
	}
	host, port, err := splitTargetHostPort(server, 43)
	if err != nil {
		return "", err
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	var conn net.Conn
	if p := GetParsedProxy(); p != nil {
		conn, err = DialViaProxy(context.Background(), p, addr, dialTimeout)
	} else {
		conn, err = net.DialTimeout("tcp", addr, dialTimeout)
	}
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(networkTimeout))
	if _, err := conn.Write([]byte(domain + "\r\n")); err != nil {
		return "", err
	}
	b, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func rdapLookup(domain, base string) (rdapResp, error) {
	return rdapGet(strings.TrimRight(base, "/") + "/domain/" + domain)
}

// rdapGet fetches an RDAP JSON document, retrying once on a transport error
// (timeout/reset) or a 429/5xx — IP/ASN go through the single rdap.org redirector,
// so a transient blip there must not fail an otherwise-resolvable query.
func rdapGet(url string) (rdapResp, error) {
	client := newHTTPClient(networkTimeout)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("Accept", "application/rdap+json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue // retry timeouts / connection resets
		}
		body, _ := io.ReadAll(resp.Body)
		retryAfter := parseRetryAfterHeader(resp.Header.Get("Retry-After"))
		resp.Body.Close()
		if resp.StatusCode == 429 {
			if attempt == 0 {
				time.Sleep(1 * time.Second)
				continue
			}
			return rdapResp{code: 429, rawBody: string(body), retryAfter: retryAfter}, nil
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("rdap %s: HTTP %d", url, resp.StatusCode)
			if attempt == 0 {
				time.Sleep(1 * time.Second)
			}
			continue // retry server errors with backoff
		}
		if resp.StatusCode == 404 {
			// Guard against HTML 404 error pages (e.g. broken Tomcat/nginx on rdap.nic.net.ng):
			// an HTML 404 is never an authoritative "domain is free" RDAP response.
			trimmed := strings.ToLower(strings.TrimSpace(string(body)))
			if strings.HasPrefix(trimmed, "<!doctype") || strings.HasPrefix(trimmed, "<html") || strings.HasPrefix(trimmed, "<head") {
				return rdapResp{}, fmt.Errorf("rdap %s: HTML 404 (server misconfigured)", url)
			}
			var obj map[string]any
			_ = json.Unmarshal(body, &obj)
			return rdapResp{obj: obj, code: 404}, nil
		}
		if resp.StatusCode != 200 {
			return rdapResp{code: resp.StatusCode}, nil
		}
		var obj map[string]any
		if err := json.Unmarshal(body, &obj); err != nil {
			return rdapResp{code: resp.StatusCode}, err
		}
		return rdapResp{obj: obj, code: 200}, nil
	}
	return rdapResp{}, lastErr
}

// QueryType auto-detects domain | ip | asn (mirrors the TS getQueryType).
func QueryType(q string) string {
	if net.ParseIP(q) != nil {
		return "ip"
	}
	s := strings.ToUpper(strings.TrimSpace(q))
	if strings.HasPrefix(s, "AS") {
		if _, err := strconv.Atoi(s[2:]); err == nil {
			return "asn"
		}
	}
	if _, err := strconv.Atoi(s); err == nil {
		return "asn"
	}
	return "domain"
}

// PerformIP / PerformASN resolve via the rdap.org bootstrap redirector (which
// follows the IANA registry to the right RIR), then map with the shared mapper.
func PerformIP(ip string) (map[string]any, error) {
	res, err := rdapGet("https://rdap.org/ip/" + ip)
	if err != nil {
		return nil, err
	}
	if res.code != 200 {
		return nil, fmt.Errorf("rdap ip lookup failed (%d) for %s", res.code, ip)
	}
	r := rdap.MapIP(ip, res.obj)
	r["raw"] = rawJSON(res.obj)
	return r, nil
}

func PerformASN(asn string) (map[string]any, error) {
	num := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(asn)), "AS")
	res, err := rdapGet("https://rdap.org/autnum/" + num)
	if err != nil {
		return nil, err
	}
	if res.code != 200 {
		return nil, fmt.Errorf("rdap asn lookup failed (%d) for %s", res.code, asn)
	}
	r := rdap.MapASN(asn, res.obj)
	r["raw"] = rawJSON(res.obj)
	return r, nil
}

// Plan resolves a query to the operation the CLI WOULD perform — without any
// network I/O. It's the deterministic dispatch decision (kind, normalized host,
// registrable domain, tld, rdap-vs-whois source + server), for --dry and tests.
func Plan(query string) map[string]any {
	host := HostFromQuery(query)
	switch QueryType(host) {
	case "ip":
		return map[string]any{"query": query, "kind": "ip", "host": host, "source": "rdap"}
	case "asn":
		return map[string]any{"query": query, "kind": "asn", "host": host, "source": "rdap"}
	}
	dom, ok := RegistrableDomain(host)
	if !ok {
		return map[string]any{"query": query, "kind": "invalid", "host": host}
	}
	tld := extractTLD(dom)
	p := map[string]any{"query": query, "kind": "domain", "host": host, "domain": dom, "tld": tld}
	if ov := engine.FindOverride(dom); ov != nil {
		if ov.Unsupported {
			p["source"] = "none"
			return p
		}
		if ov.RdapServer != "" {
			p["source"], p["server"] = "rdap", ov.RdapServer
			return p
		}
		ruleKey := ov.Rule
		if ruleKey == "" {
			ruleKey = tld
		}
		if ov.WhoisServer != "" && engine.HasRule(ruleKey) {
			p["source"], p["server"] = "whois", ov.WhoisServer
			return p
		}
	}
	td, _ := wsw.TldDetails(tld)
	switch {
	case len(td.RdapServers) > 0:
		p["source"], p["server"] = "rdap", td.RdapServers[0]
	case len(td.WhoisServer) > 0 && engine.HasRule(tld):
		p["source"], p["server"] = "whois", td.WhoisServer[0]
	default:
		p["source"] = "none"
	}
	return p
}

// TLDRecord returns the slim per-TLD record (whoisServer, rdapServers, type,
// isIDN), with the tld key prepended, for the `--tld` flag.
func TLDRecord(tld string) (map[string]any, bool) {
	td, ok := wsw.TldDetails(tld)
	if !ok {
		return nil, false
	}
	return map[string]any{
		"tld":         tld,
		"whoisServer": td.WhoisServer,
		"rdapServers": td.RdapServers,
		"type":        td.Type,
		"isIDN":       td.IsIDN,
	}, true
}

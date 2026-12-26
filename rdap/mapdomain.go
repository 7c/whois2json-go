// Package rdap maps standardized RDAP domain responses (RFC 7483) to the
// canonical result model — the Go port of src/rdap/{mapDomain,status,vcard}.ts.
// RDAP is uniform across registries, so one generic mapper covers all TLDs.
// Verified against static fixtures (tests/conformance/rdap) shared with TS.
package rdap

import (
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var canonicalCodes map[string]bool
var canonicalByLower map[string]string

// LoadCanonical reads the canonical status-code set from the compiled rules.
func LoadCanonical(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return LoadCanonicalBytes(b)
}

// LoadCanonicalBytes loads the canonical status-code set from raw JSON (e.g. embedded).
func LoadCanonicalBytes(b []byte) error {
	var c struct {
		Status struct {
			Codes []string `json:"codes"`
		} `json:"status"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	canonicalCodes = map[string]bool{}
	canonicalByLower = map[string]string{}
	for _, x := range c.Status.Codes {
		canonicalCodes[x] = true
		canonicalByLower[strings.ToLower(x)] = x
	}
	return nil
}

var ignoredStatus = map[string]bool{
	"reserved": true, "associated": true, "obscured": true, "private": true, "removed": true,
	"ds automation disabled": true, "ns automation disabled": true,
}
var reScheme = regexp.MustCompile(`(?i)^(tel|mailto|fax):`)
var reIana = regexp.MustCompile(`(?i)iana`)

// MapDomain maps a parsed RDAP domain object to a canonical result map.
func MapDomain(domain, tld, rdapServer string, rdap map[string]any) map[string]any {
	if statusHasReserved(rdap) || remarksIndicateReserved(rdap) {
		return map[string]any{"outcome": "reserved"}
	}
	out := map[string]any{"outcome": "registered"}
	out["status"] = mapStatuses(rdap["status"])
	out["nameservers"] = nameservers(rdap)
	out["created"] = eventDate(rdap, "registration")
	out["updated"] = eventDate(rdap, "last changed")
	out["expiration"] = eventDate(rdap, "expiration")
	out["transferred"] = eventDate(rdap, "transfer")
	out["registrar"] = registrar(rdap)
	out["registrant"] = registrant(rdap)
	if h, ok := rdap["handle"].(string); ok {
		out["handle"] = h
	} else {
		out["handle"] = nil
	}
	out["dnssec"] = dnssec(rdap)
	if red, ok := rdap["redacted"].([]any); ok {
		out["redacted"] = len(red) > 0
	} else {
		out["redacted"] = nil
	}
	return out
}

/* ----------------------------- status (RFC 8056) ----------------------------- */

func toCamel(s string) string {
	words := strings.Fields(strings.ToLower(strings.TrimSpace(s)))
	if len(words) == 0 {
		return ""
	}
	out := words[0]
	for _, w := range words[1:] {
		out += strings.ToUpper(w[:1]) + w[1:]
	}
	return out
}

func mapStatuses(raw any) any {
	arr, _ := raw.([]any)
	seen := map[string]bool{}
	out := []string{}
	for _, x := range arr {
		s, _ := x.(string)
		norm := strings.ToLower(strings.TrimSpace(s))
		if ignoredStatus[norm] {
			continue
		}
		code := toCamel(s)
		if norm == "active" {
			code = "ok"
		} else if c, ok := canonicalByLower[strings.ToLower(code)]; ok {
			code = c
		}
		if code == "" || seen[code] || !canonicalCodes[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func statusHasReserved(rdap map[string]any) bool {
	arr, _ := rdap["status"].([]any)
	for _, x := range arr {
		if s, _ := x.(string); strings.ToLower(s) == "reserved" {
			return true
		}
	}
	return false
}

var reservedRemarkMarkers = []string{
	"domain reserved by",
	"reserved by the registry",
	"reserved name",
	"domain is reserved",
}

func remarksIndicateReserved(rdap map[string]any) bool {
	if evs, _ := rdap["events"].([]any); len(evs) > 0 {
		return false
	}
	if ns, _ := rdap["nameservers"].([]any); len(ns) > 0 {
		return false
	}
	remarks, _ := rdap["remarks"].([]any)
	if len(remarks) == 0 {
		return false
	}
	var texts []string
	for _, r := range remarks {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if t, ok := rm["title"].(string); ok {
			texts = append(texts, t)
		}
		if desc, ok := rm["description"].([]any); ok {
			for _, d := range desc {
				if s, ok := d.(string); ok {
					texts = append(texts, s)
				}
			}
		}
	}
	joined := strings.ToLower(strings.Join(texts, "\n"))
	for _, m := range reservedRemarkMarkers {
		if strings.Contains(joined, m) {
			return true
		}
	}
	return false
}

var blocked404Markers = []string{
	"blocked domain",
	"globalblock",
	"blocked by",
	"reserved domain",
	"domain is reserved",
	"prohibited string",
}

// IsBlockedRdap404 inspects an RDAP HTTP 404 JSON body for registry-blocked /
// reserved notices (e.g. Identity Digital GlobalBlock), preventing false-free.
func IsBlockedRdap404(doc map[string]any) bool {
	if doc == nil {
		return false
	}
	var texts []string
	if t, ok := doc["title"].(string); ok {
		texts = append(texts, t)
	}
	if desc, ok := doc["description"].([]any); ok {
		for _, d := range desc {
			if s, ok := d.(string); ok {
				texts = append(texts, s)
			}
		}
	}
	if notices, ok := doc["notices"].([]any); ok {
		for _, n := range notices {
			nm, ok := n.(map[string]any)
			if !ok {
				continue
			}
			if t, ok := nm["title"].(string); ok {
				texts = append(texts, t)
			}
			if desc, ok := nm["description"].([]any); ok {
				for _, d := range desc {
					if s, ok := d.(string); ok {
						texts = append(texts, s)
					}
				}
			}
		}
	}
	joined := strings.ToLower(strings.Join(texts, "\n"))
	for _, m := range blocked404Markers {
		if strings.Contains(joined, m) {
			return true
		}
	}
	return false
}

var caller429Markers = []string{
	"your ip", "rate limit", "quota", "too many requests from", "client limit", "per-ip", "single ip",
}
var registry429Markers = []string{
	"high volume of requests", "server is busy", "temporarily unavailable", "service unavailable", "overloaded", "try again later",
}

// ParseRetryAfterHeader parses a numeric HTTP Retry-After header (seconds).
func ParseRetryAfterHeader(hdr string) *int {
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

// Extract429Detail extracts a concise human-readable message from an RDAP HTTP 429 body.
func Extract429Detail(rawBody string) string {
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

// ErrorKind429 classifies an RDAP HTTP 429 response body offline: returns
// "registry" when the server reports overload/busyness without mentioning
// client/IP rate limits, and "caller" otherwise.
func ErrorKind429(rawBody string) string {
	detail := Extract429Detail(rawBody)
	check := detail
	if check == "" {
		check = rawBody
	}
	low := strings.ToLower(check)
	for _, m := range caller429Markers {
		if strings.Contains(low, m) {
			return "caller"
		}
	}
	for _, m := range registry429Markers {
		if strings.Contains(low, m) {
			return "registry"
		}
	}
	return "caller"
}

// RateLimitedResult builds a structured RDAP HTTP 429 error result preserving
// the response body, Retry-After seconds, and caller vs registry attribution.
func RateLimitedResult(rawBody string, retryAfter *int) map[string]any {
	detail := Extract429Detail(rawBody)
	errorKind := ErrorKind429(rawBody)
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

/* ----------------------------- fields ----------------------------- */

func eventDate(rdap map[string]any, action string) any {
	evs, _ := rdap["events"].([]any)
	for _, e := range evs {
		em, _ := e.(map[string]any)
		if a, _ := em["eventAction"].(string); a == action {
			d, _ := em["eventDate"].(string)
			if d == "" {
				return nil
			}
			t, err := time.Parse(time.RFC3339Nano, d)
			if err != nil {
				return nil
			}
			return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
		}
	}
	return nil
}

func nameservers(rdap map[string]any) any {
	ns, _ := rdap["nameservers"].([]any)
	out := []string{}
	for _, n := range ns {
		nm, _ := n.(map[string]any)
		if l, _ := nm["ldhName"].(string); l != "" {
			out = append(out, strings.ToLower(l))
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func dnssec(rdap map[string]any) any {
	sd, ok := rdap["secureDNS"].(map[string]any)
	if !ok {
		return nil
	}
	ds, _ := sd["delegationSigned"].(bool)
	return ds
}

func registrar(rdap map[string]any) any {
	ents, _ := rdap["entities"].([]any)
	reg := findEntityByRole(ents, "registrar")
	if reg == nil {
		return nil
	}
	var id any = nil
	if pids, _ := reg["publicIds"].([]any); pids != nil {
		for _, p := range pids {
			pm, _ := p.(map[string]any)
			if t, _ := pm["type"].(string); reIana.MatchString(t) {
				id = pm["identifier"]
				break
			}
		}
	}
	if id == nil {
		if h, ok := reg["handle"].(string); ok {
			id = h
		}
	}
	name := firstNonNil(vcardField(reg, "fn"), vcardField(reg, "org"))
	if name == nil {
		if h, ok := reg["handle"].(string); ok {
			name = h
		}
	}
	url := vcardField(reg, "url")
	if url == nil {
		if links, _ := reg["links"].([]any); links != nil {
			for _, l := range links {
				lm, _ := l.(map[string]any)
				if rel, _ := lm["rel"].(string); rel == "about" || rel == "self" {
					url = lm["href"]
					break
				}
			}
		}
	}
	src := reg
	if abuse := findEntityByRole([]any{reg}, "abuse"); abuse != nil {
		src = abuse
	}
	m := map[string]any{
		"name":  name,
		"url":   url,
		"id":    id,
		"email": stripScheme(vcardField(src, "email")),
		"phone": stripScheme(vcardField(src, "tel")),
	}
	if p43, _ := rdap["port43"].(string); strings.TrimSpace(p43) != "" {
		m["whoisServer"] = strings.TrimSpace(p43)
	} else if p43, _ := reg["port43"].(string); strings.TrimSpace(p43) != "" {
		m["whoisServer"] = strings.TrimSpace(p43)
	}
	return m
}

var redactedExact = map[string]bool{
	"n/a": true, "none": true, "-": true, "private": true, "private person": true,
	"private company": true, "redacted": true, "hidden": true, "hidden!": true,
	"not disclosed": true, "not applicable": true,
}
var redactedSubstr = []string{
	"redacted", "not disclosed", "statutory masking", "gdpr masked", "data protected", "hidden personal data",
}

func cleanNonRedacted(v any) any {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	low := strings.ToLower(s)
	if redactedExact[low] {
		return nil
	}
	for _, sub := range redactedSubstr {
		if strings.Contains(low, sub) {
			return nil
		}
	}
	return s
}

func registrant(rdap map[string]any) any {
	ents, _ := rdap["entities"].([]any)
	ent := findEntityByRole(ents, "registrant")
	if ent == nil {
		return nil
	}
	org := cleanNonRedacted(vcardField(ent, "org"))
	var country, state any
	if va, _ := ent["vcardArray"].([]any); len(va) >= 2 {
		if props, _ := va[1].([]any); props != nil {
			for _, p := range props {
				pr, _ := p.([]any)
				if len(pr) >= 4 {
					if name, _ := pr[0].(string); name == "adr" {
						if params, _ := pr[1].(map[string]any); params != nil {
							country = cleanNonRedacted(params["cc"])
						}
						if arr, _ := pr[3].([]any); arr != nil {
							if country == nil && len(arr) > 6 {
								country = cleanNonRedacted(arr[6])
							}
							if len(arr) > 4 {
								state = cleanNonRedacted(arr[4])
							}
						}
						break
					}
				}
			}
		}
	}
	if org == nil && country == nil && state == nil {
		return nil
	}
	return map[string]any{"org": org, "country": country, "state": state}
}

/* ----------------------------- vcard / entities ----------------------------- */

func vcardField(entity map[string]any, field string) any {
	va, _ := entity["vcardArray"].([]any)
	if len(va) < 2 {
		return nil
	}
	props, _ := va[1].([]any)
	for _, p := range props {
		pr, _ := p.([]any)
		if len(pr) >= 4 {
			if name, _ := pr[0].(string); name == field {
				if v, ok := pr[3].(string); ok && v != "" {
					return v
				}
				if arr, ok := pr[3].([]any); ok {
					parts := []string{}
					for _, x := range arr {
						if s, ok := x.(string); ok && s != "" {
							parts = append(parts, s)
						}
					}
					if len(parts) > 0 {
						return strings.Join(parts, ", ")
					}
				}
				return nil
			}
		}
	}
	return nil
}

func findEntityByRole(entities []any, role string) map[string]any {
	for _, e := range entities {
		em, _ := e.(map[string]any)
		if em == nil {
			continue
		}
		if roles, _ := em["roles"].([]any); containsStr(roles, role) {
			return em
		}
		if nested, _ := em["entities"].([]any); nested != nil {
			if r := findEntityByRole(nested, role); r != nil {
				return r
			}
		}
	}
	return nil
}

/* ----------------------------- helpers ----------------------------- */

func stripScheme(v any) any {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	s = strings.TrimSpace(reScheme.ReplaceAllString(s, ""))
	if s == "" {
		return nil
	}
	return s
}
func containsStr(arr []any, want string) bool {
	for _, x := range arr {
		if s, _ := x.(string); s == want {
			return true
		}
	}
	return false
}
func firstNonNil(a, b any) any {
	if a != nil {
		return a
	}
	return b
}

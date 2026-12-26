// Package engine is the Go interpreter for the language-neutral per-TLD WHOIS
// rules (data/rules.generated.json), mirroring src/engine/whoisEngine.ts. Both
// engines implement the same primitive set and are verified against the shared
// conformance suite. (PoC subset: predicates contains/containsAny/matches/
// keyExists/keyEquals/allOf/anyOf/default; extractors kv/kvMulti; transforms;
// iso dates; status maps; fixed status. Named strategies: TODO, uk-only.)
package engine

import (
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ServerOverride is a declarative per-suffix / sub-registry override from rules/overrides.yaml.
type ServerOverride struct {
	WhoisServer string `json:"whoisServer"`
	RdapServer  string `json:"rdapServer"`
	Rule        string `json:"rule"`
	Unsupported bool   `json:"unsupported"`
	ErrorKind   string `json:"errorKind"`
	Note        string `json:"note"`
}

var (
	statusCodes map[string]bool
	statusMaps  map[string]map[string]string
	whoisRules  map[string]map[string]any
	overrides   map[string]ServerOverride
	reCache     = map[string]*regexp.Regexp{}
)

// whoisErr is a parse failure (equivalent to the TS engine throwing).
type whoisErr struct{ msg string }

func (e whoisErr) Error() string { return e.msg }

// LoadRules reads the compiled rule bundle produced by codegen/compile-rules.js.
func LoadRules(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return LoadRulesBytes(b)
}

// LoadRulesBytes loads the compiled rule bundle from raw JSON (e.g. embedded).
func LoadRulesBytes(b []byte) error {
	var compiled struct {
		Status struct {
			Codes []string                     `json:"codes"`
			Maps  map[string]map[string]string `json:"maps"`
		} `json:"status"`
		Whois     map[string]map[string]any `json:"whois"`
		Overrides map[string]ServerOverride `json:"overrides"`
	}
	if err := json.Unmarshal(b, &compiled); err != nil {
		return err
	}
	statusCodes = map[string]bool{}
	for _, c := range compiled.Status.Codes {
		statusCodes[c] = true
	}
	statusMaps = compiled.Status.Maps
	whoisRules = compiled.Whois
	overrides = map[string]ServerOverride{}
	for k, v := range compiled.Overrides {
		overrides[strings.ToLower(k)] = v
	}
	return nil
}

// FindOverride returns the longest-matching suffix override for domain (e.g. "ukserp.ac.uk" → "ac.uk", "police.uk" → "police.uk").
func FindOverride(domain string) *ServerOverride {
	low := strings.ToLower(strings.TrimRight(strings.TrimSpace(domain), "."))
	labels := strings.Split(low, ".")
	for i := 0; i < len(labels); i++ {
		suffix := strings.Join(labels[i:], ".")
		if ov, ok := overrides[suffix]; ok {
			c := ov
			return &c
		}
	}
	return nil
}

// HasRule reports whether a WHOIS rule exists for the tld.
func HasRule(tld string) bool { _, ok := whoisRules[tld]; return ok }

// Run interprets the rule for tld → canonical result map (or error == "threw").
func Run(domain, tld, whoisServer, raw string) (map[string]any, error) {
	rule, ok := whoisRules[tld]
	if !ok {
		return nil, whoisErr{"no rule for " + tld}
	}
	if ws, ok := rule["expectWhoisServer"].(string); ok && ws != whoisServer {
		return nil, whoisErr{"unexpected whois server"}
	}
	if rc, ok := rule["requireContains"].([]any); ok {
		for _, m := range rc {
			if !strings.Contains(raw, m.(string)) {
				return nil, whoisErr{"missing required marker"}
			}
		}
	}

	outcome, message, errorKind, fixed, err := detect(rule, raw, domain)
	if err != nil {
		return nil, err
	}
	switch outcome {
	case "free", "reserved", "premium", "invalid":
		return map[string]any{"outcome": outcome}, nil
	case "error":
		if message == "" {
			message = "server error"
		}
		m := map[string]any{"outcome": "error", "error": message}
		if errorKind != "" {
			m["errorKind"] = errorKind
		}
		return m, nil
	case "registered":
		return buildRegistered(rule, raw, fixed)
	default:
		return nil, whoisErr{"unhandled outcome " + outcome}
	}
}

/* ----------------------------- detection ----------------------------- */

func detect(rule map[string]any, raw, domain string) (outcome, message, errorKind string, fixed []string, err error) {
	steps, _ := rule["detect"].([]any)
	for _, sAny := range steps {
		step := sAny.(map[string]any)
		if d, ok := step["default"]; ok {
			if d == "throw" {
				break
			}
			return d.(string), getStr(step, "message"), getStr(step, "errorKind"), strSlice(step["status"]), nil
		}
		if evalPred(step["when"].(map[string]any), raw, domain) {
			return step["outcome"].(string), getStr(step, "message"), getStr(step, "errorKind"), strSlice(step["status"]), nil
		}
	}
	return "", "", "", nil, whoisErr{"unrecognized WHOIS format"}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func domainValueMatches(actualRaw, domain string) bool {
	fields := strings.Fields(strings.TrimSpace(actualRaw))
	if len(fields) == 0 {
		return false
	}
	a := strings.ToLower(strings.Trim(fields[0], "."))
	d := strings.ToLower(strings.TrimRight(strings.TrimSpace(domain), "."))
	if a == "" || d == "" {
		return false
	}
	if a == d {
		return true
	}
	aLabels := strings.Split(a, ".")
	dLabels := strings.Split(d, ".")
	if len(aLabels) != len(dLabels) || len(aLabels) < 2 {
		return false
	}
	for i := range aLabels {
		al, dl := aLabels[i], dLabels[i]
		if al == dl {
			continue
		}
		if !isASCII(al) && strings.HasPrefix(dl, "xn--") {
			continue
		}
		if !isASCII(dl) && strings.HasPrefix(al, "xn--") {
			continue
		}
		return false
	}
	return true
}

func evalPred(p map[string]any, raw, domain string) bool {
	sub := func(s string) string { return strings.ReplaceAll(s, "{domain}", domain) }
	if v, ok := p["contains"]; ok {
		return strings.Contains(strings.ToLower(raw), strings.ToLower(sub(v.(string))))
	}
	if v, ok := p["containsAny"]; ok {
		for _, s := range v.([]any) {
			if strings.Contains(strings.ToLower(raw), strings.ToLower(sub(s.(string)))) {
				return true
			}
		}
		return false
	}
	if v, ok := p["matches"]; ok {
		return re("(?im)" + v.(string)).MatchString(raw)
	}
	if v, ok := p["keyExists"]; ok {
		return kv(raw, v.(string)) != nil
	}
	if v, ok := p["keyMatchesDomain"]; ok {
		actual := kv(raw, v.(string))
		return actual != nil && domainValueMatches(*actual, domain)
	}
	if v, ok := p["keyEquals"]; ok {
		ke := v.(map[string]any)
		actual := kv(raw, ke["key"].(string))
		if actual == nil {
			return false
		}
		expected := sub(ke["value"].(string))
		if ci, _ := ke["ci"].(bool); ci {
			return strings.EqualFold(*actual, expected)
		}
		return *actual == expected
	}
	if v, ok := p["allOf"]; ok {
		for _, x := range v.([]any) {
			if !evalPred(x.(map[string]any), raw, domain) {
				return false
			}
		}
		return true
	}
	if v, ok := p["anyOf"]; ok {
		for _, x := range v.([]any) {
			if evalPred(x.(map[string]any), raw, domain) {
				return true
			}
		}
		return false
	}
	panic("unknown predicate")
}

/* ----------------------------- extraction ----------------------------- */

func buildRegistered(rule map[string]any, raw string, fixed []string) (map[string]any, error) {
	ex, _ := rule["extract"].(map[string]any)
	out := map[string]any{"outcome": "registered"}

	for _, k := range []string{"created", "updated", "expiration"} {
		d, err := fieldDate(raw, ex, k)
		if err != nil {
			return nil, err
		}
		out[k] = d
	}
	nsAny, err := fieldNameservers(raw, ex)
	if err != nil {
		return nil, err
	}
	if ns, ok := nsAny.([]string); ok {
		// Canonical-model invariant: nameservers are lowercased (matches the TS
		// WhoisResultRegistered constructor), for both kv and strategy paths.
		for i := range ns {
			ns[i] = strings.ToLower(ns[i])
		}
		out["nameservers"] = ns
	} else {
		out["nameservers"] = nil
	}

	if fixed != nil {
		s, err := mapFixed(fixed)
		if err != nil {
			return nil, err
		}
		out["status"] = s
	} else {
		s, err := fieldStatus(raw, ex)
		if err != nil {
			return nil, err
		}
		out["status"] = s
	}
	reg, err := fieldRegistrar(raw, ex)
	if err != nil {
		return nil, err
	}
	out["registrar"] = reg

	if ex != nil {
		if hs, ok := ex["handle"].(map[string]any); ok {
			if k, _ := hs["kv"].(string); k != "" {
				if v := kv(raw, k); v != nil {
					out["handle"] = *v
				} else {
					out["handle"] = nil
				}
			}
		}
		if ds, ok := ex["dnssec"].(map[string]any); ok {
			out["dnssec"] = fieldDnssec(raw, ds)
		}
		if _, ok := ex["transferred"].(map[string]any); ok {
			d, err := fieldDate(raw, ex, "transferred")
			if err != nil {
				return nil, err
			}
			out["transferred"] = d
		}
		if rs, ok := ex["registrant"].(map[string]any); ok {
			out["registrant"] = fieldRegistrant(raw, rs)
		}
	}

	if required(ex, "created") && out["created"] == nil {
		return nil, whoisErr{"missing Creation Date"}
	}
	if required(ex, "expiration") && out["expiration"] == nil {
		return nil, whoisErr{"missing Expiry Date"}
	}
	if registrarNameRequired(ex) {
		if out["registrar"] == nil {
			return nil, whoisErr{"missing Registrar"}
		}
	}
	return out, nil
}

var redactedExact = map[string]bool{
	"n/a": true, "none": true, "-": true, "private": true, "private person": true,
	"private company": true, "redacted": true, "hidden": true, "hidden!": true,
	"not disclosed": true, "not applicable": true,
}
var redactedSubstr = []string{
	"redacted", "not disclosed", "statutory masking", "gdpr masked", "data protected", "hidden personal data",
}

// CleanNonRedacted strips GDPR/privacy placeholders identically across all 4 engines.
func CleanNonRedacted(v *string) any {
	if v == nil {
		return nil
	}
	s := strings.TrimSpace(*v)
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

func fieldRegistrant(raw string, spec map[string]any) any {
	get := func(name string) any {
		s, _ := spec[name].(map[string]any)
		if s == nil {
			return nil
		}
		k, _ := s["kv"].(string)
		if k == "" {
			return nil
		}
		return CleanNonRedacted(kv(raw, k))
	}
	org, country, state := get("org"), get("country"), get("state")
	if org == nil && country == nil && state == nil {
		return nil
	}
	return map[string]any{"org": org, "country": country, "state": state}
}

// fieldDnssec normalizes a WHOIS DNSSEC field value to bool or nil identically across engines.
func fieldDnssec(raw string, spec map[string]any) any {
	k, _ := spec["kv"].(string)
	if k == "" {
		return nil
	}
	v := kv(raw, k)
	if v == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(*v)) {
	case "signeddelegation", "signed delegation", "signed", "yes", "active", "true", "delegationsigned", "서명":
		return true
	case "unsigned", "unsigned delegation", "unsigneddelegation", "no", "inactive", "false", "not signed", "미서명":
		return false
	default:
		return nil
	}
}

// Named strategies — the Go side of the controlled escape hatch (uk only here).
var strategies = map[string]func(raw string, spec map[string]any) (any, error){
	"uk-dates":       ukDate,
	"uk-status":      func(raw string, _ map[string]any) (any, error) { return ukStatus(raw) },
	"uk-nameservers": func(raw string, _ map[string]any) (any, error) { return ukNameservers(raw), nil },
	"uk-registrar":   func(raw string, _ map[string]any) (any, error) { return ukRegistrar(raw), nil },
}

func callStrategy(raw string, spec map[string]any) (any, error) {
	name, _ := spec["strategy"].(string)
	fn, ok := strategies[name]
	if !ok {
		return nil, whoisErr{"unknown strategy " + name}
	}
	return fn(raw, spec)
}

func fieldDate(raw string, ex map[string]any, key string) (any, error) {
	spec, _ := ex[key].(map[string]any)
	if spec == nil {
		return nil, nil
	}
	if spec["strategy"] != nil {
		return callStrategy(raw, spec)
	}
	v := dateValue(raw, spec)
	if v == nil {
		return nil, nil
	}
	iso := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z07:00") }
	ai := func(s string) int { n, _ := strconv.Atoi(s); return n }
	switch spec["date"] {
	case "ymd-mon": // "YYYY-Mon-DD" (.tr "2023-Jan-20.") — UTC midnight
		m := reYmdMon.FindStringSubmatch(*v)
		mo := -1
		if m != nil {
			mo = monthIndex(m[2])
		}
		if m == nil || mo < 0 {
			return nil, whoisErr{"invalid ymd-mon date " + *v}
		}
		return iso(time.Date(ai(m[1]), time.Month(mo+1), ai(m[3]), 0, 0, 0, 0, time.UTC)), nil
	case "ymdhms-tz": // "YYYY-MM-DD HH:MM:SS (UTC+8)" (.tw) — shift offset to UTC
		m := reYmdHmsTz.FindStringSubmatch(*v)
		if m == nil {
			return nil, whoisErr{"invalid ymdhms-tz date " + *v}
		}
		t := time.Date(ai(m[1]), time.Month(ai(m[2])), ai(m[3]), ai(m[4]), ai(m[5]), ai(m[6]), 0, time.UTC)
		return iso(t.Add(-time.Duration(ai(m[7])) * time.Hour)), nil // UTC = local − offset
	case "iso":
		if t, err := time.Parse(time.RFC3339Nano, *v); err == nil {
			return iso(t), nil
		}
		// date-only "YYYY-MM-DD" (.it Expire Date) — UTC midnight, matching JS new Date().
		if t, err := time.Parse("2006-01-02", *v); err == nil {
			return iso(t), nil
		}
		return nil, whoisErr{"invalid date " + *v}
	case "ymdhms": // "YYYY-MM-DD HH:MM:SS[ +03:00|CLST|GMT+0:00]" — UTC (shifts when TZ present)
		m := reYmdHms.FindStringSubmatch(*v)
		if m == nil {
			return nil, whoisErr{"invalid ymdhms date " + *v}
		}
		tzMin := trailingTzMinutes(m[7])
		t := time.Date(ai(m[1]), time.Month(ai(m[2])), ai(m[3]), ai(m[4]), ai(m[5]), ai(m[6]), 0, time.UTC)
		return iso(t.Add(-time.Duration(tzMin) * time.Minute)), nil
	case "ymd-compact": // "YYYYMMDD" possibly with a trailing token (.br) — UTC midnight
		m := reYmdCompact.FindStringSubmatch(*v)
		if m == nil {
			return nil, whoisErr{"invalid ymd-compact date " + *v}
		}
		t := time.Date(ai(m[1]), time.Month(ai(m[2])), ai(m[3]), 0, 0, 0, 0, time.UTC)
		return iso(t), nil
	case "ymd-dot": // "YYYY.MM.DD[ HH:MM:SS]" (.pl, .kr) — UTC
		m := reYmdDot.FindStringSubmatch(*v)
		if m == nil {
			return nil, whoisErr{"invalid ymd-dot date " + *v}
		}
		t := time.Date(ai(m[1]), time.Month(ai(m[2])), ai(m[3]), ai(m[4]), ai(m[5]), ai(m[6]), 0, time.UTC)
		return iso(t), nil
	case "dmy": // "DD[./-]MM[./-]YYYY[ HH:MM:SS][ TZ]" (.pt, .rs, .tn, .il, ...) — UTC (shifts when TZ present)
		m := reDmy.FindStringSubmatch(*v)
		if m == nil {
			return nil, whoisErr{"invalid dmy date " + *v}
		}
		tzMin := 0
		if m[4] != "" {
			tzMin = trailingTzMinutes(m[7])
		}
		t := time.Date(ai(m[3]), time.Month(ai(m[2])), ai(m[1]), ai(m[4]), ai(m[5]), ai(m[6]), 0, time.UTC)
		return iso(t.Add(-time.Duration(tzMin) * time.Minute)), nil
	case "dmy-mon": // "DD-Mon-YYYY[ HH:MM:SS]" (.qa) — UTC
		m := reDmyMon.FindStringSubmatch(*v)
		mo := -1
		if m != nil {
			mo = monthIndex(m[2])
		}
		if m == nil || mo < 0 {
			return nil, whoisErr{"invalid dmy-mon date " + *v}
		}
		t := time.Date(ai(m[3]), time.Month(mo+1), ai(m[1]), ai(m[4]), ai(m[5]), ai(m[6]), 0, time.UTC)
		return iso(t), nil
	case "ymd-slash": // "YYYY/MM/DD[ HH:MM:SS][ (JST)]" (.jp) — UTC (shifts when TZ present)
		m := reYmdSlash.FindStringSubmatch(*v)
		if m == nil {
			return nil, whoisErr{"invalid ymd-slash date " + *v}
		}
		tzMin := 0
		if m[4] != "" {
			tzMin = trailingTzMinutes(m[7])
		}
		t := time.Date(ai(m[1]), time.Month(ai(m[2])), ai(m[3]), ai(m[4]), ai(m[5]), ai(m[6]), 0, time.UTC)
		return iso(t.Add(-time.Duration(tzMin) * time.Minute)), nil
	case "en-date": // "Tue Dec 12 2000" (.be), "Tue Jan 16 10:31:46 2001" (.kg), "30th April 2003 at 00:00:00.000" (.gg/.je)
		if m := reEnDate1.FindStringSubmatch(*v); m != nil {
			if mo := monthIndexFull(m[1]); mo >= 0 {
				return iso(time.Date(ai(m[6]), time.Month(mo+1), ai(m[2]), ai(m[3]), ai(m[4]), ai(m[5]), 0, time.UTC)), nil
			}
		}
		if m := reEnDate2.FindStringSubmatch(*v); m != nil {
			if mo := monthIndexFull(m[2]); mo >= 0 {
				return iso(time.Date(ai(m[3]), time.Month(mo+1), ai(m[1]), ai(m[4]), ai(m[5]), ai(m[6]), 0, time.UTC)), nil
			}
		}
		return nil, whoisErr{"invalid en-date " + *v}
	}
	return nil, whoisErr{"unsupported date format"}
}

func fieldNameservers(raw string, ex map[string]any) (any, error) {
	spec, _ := ex["nameservers"].(map[string]any)
	if spec == nil {
		return nil, nil
	}
	if spec["strategy"] != nil {
		return callStrategy(raw, spec)
	}
	trans := strSlice(spec["transform"])
	ns := []string{}
	if sec, ok := spec["section"].(map[string]any); ok {
		for _, l := range sectionLines(raw, sec) {
			if v := transform(strings.TrimSpace(l), trans); v != "" {
				ns = append(ns, v)
			}
		}
	} else if pat, ok := spec["regex"].(string); ok && pat != "" {
		for _, m := range re("(?im)" + pat).FindAllStringSubmatch(raw, -1) {
			if len(m) >= 2 {
				if v := transform(strings.TrimSpace(m[1]), trans); v != "" {
					ns = append(ns, v)
				}
			}
		}
	} else {
		k, _ := spec["kvMulti"].(string)
		for _, v := range kvMulti(raw, k) {
			ns = append(ns, transform(v, trans))
		}
	}
	if len(ns) == 0 {
		return nil, nil
	}
	return ns, nil
}

func fieldStatus(raw string, ex map[string]any) (any, error) {
	spec, _ := ex["status"].(map[string]any)
	if spec == nil {
		return nil, nil
	}
	if spec["strategy"] != nil {
		return callStrategy(raw, spec)
	}
	k, _ := spec["kvMulti"].(string)
	trans := strSlice(spec["transform"])
	mapName, _ := spec["map"].(string)
	if mapName == "" {
		mapName = "epp"
	}
	var values []string
	if pat, ok := spec["regex"].(string); ok && pat != "" {
		for _, m := range re("(?im)" + pat).FindAllStringSubmatch(raw, -1) {
			if len(m) >= 2 {
				if v := strings.TrimSpace(m[1]); v != "" {
					values = append(values, v)
				}
			}
		}
	} else if k != "" {
		values = kvMulti(raw, k)
	}
	if sep, ok := spec["split"].(string); ok {
		var split []string
		for _, v := range values {
			split = append(split, strings.Split(v, sep)...)
		}
		values = split
	}
	items := []string{}
	for _, t := range values {
		if c, ok := mapStatus(transform(t, trans), mapName); ok {
			items = append(items, c)
		}
	}
	if len(items) == 0 {
		return nil, nil
	}
	return items, nil
}

func fieldRegistrar(raw string, ex map[string]any) (any, error) {
	spec, _ := ex["registrar"].(map[string]any)
	if spec == nil {
		return nil, nil
	}
	if spec["strategy"] != nil {
		return callStrategy(raw, spec)
	}
	scope := raw
	if sec, ok := spec["section"].(map[string]any); ok {
		lines := sectionLines(raw, sec)
		if spec["firstLine"] == true {
			for _, l := range lines {
				if t := strings.TrimSpace(l); t != "" {
					return map[string]any{"name": t, "url": nil, "id": nil, "email": nil, "phone": nil}, nil
				}
			}
			return nil, nil
		}
		scope = strings.Join(lines, "\n")
	}
	get := func(name string) any {
		s, _ := spec[name].(map[string]any)
		if s == nil {
			return nil
		}
		k, _ := s["kv"].(string)
		if v := kv(scope, k); v != nil {
			return *v
		}
		return nil
	}
	n, u, id, e, p, ws := get("name"), get("url"), get("id"), get("email"), get("phone"), get("whoisServer")
	if n == nil && u == nil && id == nil && e == nil && p == nil && ws == nil {
		return nil, nil
	}
	m := map[string]any{"name": n, "url": u, "id": id, "email": e, "phone": p}
	if ws != nil {
		m["whoisServer"] = ws
	}
	return m, nil
}

// mapStatus returns (canonical, ok); ok=false means the token is unknown and
// should be skipped (lenient), matching the TS engine.
func mapStatus(token, mapName string) (string, bool) {
	m := statusMaps[mapName]
	canonical := token
	if len(m) > 0 {
		if v, ok := m[token]; ok {
			canonical = v
		}
	}
	if !statusCodes[canonical] {
		return "", false
	}
	return canonical, true
}

func mapFixed(codes []string) (any, error) {
	out := []string{}
	for _, c := range codes {
		if !statusCodes[c] {
			return nil, whoisErr{"unknown status code " + c}
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

/* ----------------------------- primitives ----------------------------- */

func re(pat string) *regexp.Regexp {
	if r, ok := reCache[pat]; ok {
		return r
	}
	r := regexp.MustCompile(pat)
	reCache[pat] = r
	return r
}
func kvPattern(key string) string {
	return `(?im)^[^\S\r\n]*` + regexp.QuoteMeta(key) + `[^\S\r\n]*:[^\S\r\n]*(.+)$`
}
func kv(raw, key string) *string {
	m := re(kvPattern(key)).FindStringSubmatch(raw)
	if m == nil {
		return nil
	}
	v := strings.TrimSpace(m[1])
	if v == "" {
		return nil
	}
	return &v
}
func kvMulti(raw, key string) []string {
	out := []string{}
	for _, m := range re(kvPattern(key)).FindAllStringSubmatch(raw, -1) {
		if v := strings.TrimSpace(m[1]); v != "" {
			out = append(out, v)
		}
	}
	return out
}
func transform(v string, ts []string) string {
	for _, t := range ts {
		switch t {
		case "trim":
			v = strings.TrimSpace(v)
		case "lower":
			v = strings.ToLower(v)
		case "upper":
			v = strings.ToUpper(v)
		case "firstToken":
			if f := strings.Fields(v); len(f) > 0 {
				v = f[0]
			}
		case "stripTrailingDot":
			v = strings.TrimSuffix(v, ".")
		case "stripTrailingComma":
			v = strings.TrimSuffix(v, ",")
		}
	}
	return v
}

var (
	reYmdHms     = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})(.*)$`)
	reYmdCompact = regexp.MustCompile(`^([0-9]{4})([0-9]{2})([0-9]{2})`)
	reYmdDot     = regexp.MustCompile(`^([0-9]{4})\.\s*([0-9]{2})\.\s*([0-9]{2})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?`)
	reDmy        = regexp.MustCompile(`^([0-9]{2})[./-]([0-9]{2})[./-]([0-9]{4})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?(.*)$`)
	reDmyMon     = regexp.MustCompile(`^([0-9]{1,2})[-\s]([A-Za-z]{3})[-\s]([0-9]{4})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?`)
	reYmdSlash   = regexp.MustCompile(`^([0-9]{4})/([0-9]{2})/([0-9]{2})(?:[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}))?(.*)$`)
	reYmdMon     = regexp.MustCompile(`^([0-9]{4})-([A-Za-z]{3})-([0-9]{2})`)
	reYmdHmsTz   = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2}).*\(UTC([+-]?[0-9]{1,2})\)`)
	reEnDate1    = regexp.MustCompile(`^(?:[A-Za-z]{3},?\s+)?([A-Za-z]{3,9})\s+([0-9]{1,2})(?:st|nd|rd|th)?,?\s+(?:([0-9]{2}):([0-9]{2}):([0-9]{2})\s+)?([0-9]{4})`)
	reEnDate2    = regexp.MustCompile(`^(?:[A-Za-z]{3,9},?\s+)?([0-9]{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\s+([0-9]{4})(?:\s+(?:at\s+)?([0-9]{2}):([0-9]{2}):([0-9]{2}))?`)
	reTzGmt      = regexp.MustCompile(`(?i)(?:GMT|UTC)\s*([+-])([0-9]{1,2})(?::([0-9]{2}))?`)
	reTzNum      = regexp.MustCompile(`([+-])([0-9]{2}):?([0-9]{2})\b`)
	reTzNamed    = regexp.MustCompile(`(?i)\b(JST|KST|CLST|CLT|EEST|EET|CEST|CET|BRT|MSK|IST)\b`)
	reLine       = regexp.MustCompile(`\r?\n`)
	reMatcher    = regexp.MustCompile(`^/(.*)/([a-z]*)$`)
	months       = []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}
	monthMapFull = map[string]int{
		"jan": 0, "january": 0, "feb": 1, "february": 1, "mar": 2, "march": 2, "apr": 3, "april": 3,
		"may": 4, "jun": 5, "june": 5, "jul": 6, "july": 6, "aug": 7, "august": 7,
		"sep": 8, "sept": 8, "september": 8, "oct": 9, "october": 9, "nov": 10, "november": 10, "dec": 11, "december": 11,
	}
	namedTzMins = map[string]int{
		"JST": 540, "KST": 540, "CLST": -180, "CLT": -240, "EEST": 180, "EET": 120,
		"CEST": 120, "CET": 60, "BRT": -180, "MSK": 180, "IST": 330,
	}
)

func monthIndex(name string) int {
	n := strings.ToLower(name)
	for i, m := range months {
		if m == n {
			return i
		}
	}
	return -1
}

func monthIndexFull(name string) int {
	if idx, ok := monthMapFull[strings.ToLower(name)]; ok {
		return idx
	}
	return -1
}

func trailingTzMinutes(tail string) int {
	if tail == "" {
		return 0
	}
	if m := reTzGmt.FindStringSubmatch(tail); m != nil {
		sign := 1
		if m[1] == "-" {
			sign = -1
		}
		h, _ := strconv.Atoi(m[2])
		mi, _ := strconv.Atoi(m[3])
		return sign * (h*60 + mi)
	}
	if m := reTzNum.FindStringSubmatch(tail); m != nil {
		sign := 1
		if m[1] == "-" {
			sign = -1
		}
		h, _ := strconv.Atoi(m[2])
		mi, _ := strconv.Atoi(m[3])
		return sign * (h*60 + mi)
	}
	if m := reTzNamed.FindStringSubmatch(tail); m != nil {
		return namedTzMins[strings.ToUpper(m[1])]
	}
	return 0
}

// dateValue resolves the raw date string from either a kv key or a regex group 1.
func dateValue(raw string, spec map[string]any) *string {
	scope := raw
	if sec, ok := spec["section"].(map[string]any); ok {
		scope = strings.Join(sectionLines(raw, sec), "\n")
	}
	if k, ok := spec["kv"].(string); ok {
		return kv(scope, k)
	}
	if pat, ok := spec["regex"].(string); ok {
		if m := re("(?im)" + pat).FindStringSubmatch(scope); m != nil && len(m) > 1 {
			if v := strings.TrimSpace(m[1]); v != "" {
				return &v
			}
		}
	}
	return nil
}

// sectionLines slices the block beneath a header line. `start` is a substring (or
// /regex/) marking the header; `end` is 'blank' (default), 'dedent' (next column-0
// line), or a /regex/ tested per line. A blank line always terminates. Mirrors the
// TS sectionLines.
func sectionLines(raw string, sec map[string]any) []string {
	lines := reLine.Split(raw, -1)
	start, _ := sec["start"].(string)
	matchStart := lineMatcher(start)
	startIdx := -1
	for i, l := range lines {
		if matchStart(l) {
			startIdx = i
			break
		}
	}
	if startIdx < 0 {
		return nil
	}
	endMode, _ := sec["end"].(string)
	if endMode == "" {
		endMode = "blank"
	}
	var endRe *regexp.Regexp
	if endMode != "blank" && endMode != "dedent" {
		endRe = regexp.MustCompile(endMode)
	}
	out := []string{}
	for i := startIdx + 1; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			break
		}
		if endMode == "dedent" && len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			break
		}
		if endRe != nil && endRe.MatchString(line) {
			break
		}
		out = append(out, line)
	}
	return out
}

func lineMatcher(start string) func(string) bool {
	if m := reMatcher.FindStringSubmatch(start); m != nil {
		pat := m[1]
		if m[2] != "" {
			pat = "(?" + m[2] + ")" + pat
		}
		re := regexp.MustCompile(pat)
		return func(l string) bool { return re.MatchString(l) }
	}
	return func(l string) bool { return strings.Contains(l, start) }
}

func required(ex map[string]any, key string) bool {
	s, _ := ex[key].(map[string]any)
	if s == nil {
		return false
	}
	r, _ := s["required"].(bool)
	return r
}
func registrarNameRequired(ex map[string]any) bool {
	r, _ := ex["registrar"].(map[string]any)
	if r == nil {
		return false
	}
	return required(r, "name")
}
func getStr(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}
func strSlice(v any) []string {
	a, ok := v.([]any)
	if !ok {
		return nil
	}
	out := []string{}
	for _, x := range a {
		out = append(out, x.(string))
	}
	return out
}

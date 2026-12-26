// Package format renders a whois2json result value (the same map/slice/scalar
// space the engine produces) as JSON, compact, ndjson, YAML, XML, Markdown, text
// or CSV. It mirrors src/tools/format.ts. Go maps have no insertion order, so a
// canonical key order (keyOrder) reproduces the TS field order for parity.
package format

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// keyOrder is the canonical field order for result objects (matches the TS CLI).
// Keys not listed sort alphabetically after these, so output is deterministic.
var keyOrder = []string{
	"time", "query", "tld", "whoisServer", "rdapServer", "outcome", "domain",
	"objectType", "handle", "name", "url", "id", "email", "phone", "status",
	"nameservers", "created", "updated", "expiration", "transferred",
	"ageDays", "expiresInDays", "expiringSoon",
	"registrar", "registrant", "org", "state", "dnssec", "redacted",
	"contacts", "events", "cidr", "startAddress", "endAddress", "ipVersion",
	"type", "country", "startAutnum", "endAutnum", "source", "verify", "error", "errorKind", "retryAfter",
}

var keyRank = func() map[string]int {
	m := map[string]int{}
	for i, k := range keyOrder {
		m[k] = i
	}
	return m
}()

// orderedKeys returns a map's keys in canonical order (known keys first, then
// the remainder alphabetically).
func orderedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.SliceStable(ks, func(i, j int) bool {
		ri, oki := keyRank[ks[i]]
		rj, okj := keyRank[ks[j]]
		if oki && okj {
			return ri < rj
		}
		if oki != okj {
			return oki // known keys precede unknown
		}
		return ks[i] < ks[j]
	})
	return ks
}

func isObject(v any) bool { _, ok := v.(map[string]any); return ok }
func isArray(v any) ([]any, bool) {
	switch a := v.(type) {
	case []any:
		return a, true
	case []string:
		out := make([]any, len(a))
		for i, s := range a {
			out[i] = s
		}
		return out, true
	}
	return nil, false
}
func isContainer(v any) bool { _, a := isArray(v); return a || isObject(v) }
func isEmptyContainer(v any) bool {
	if a, ok := isArray(v); ok {
		return len(a) == 0
	}
	if m, ok := v.(map[string]any); ok {
		return len(m) == 0
	}
	return true
}

func collapse(rows []any) any {
	if len(rows) == 1 {
		return rows[0]
	}
	return rows
}

// FormatOutput renders rows in the requested format (json is the default).
func FormatOutput(rows []any, format string, color bool) string {
	if (format == "json" || format == "") && color {
		return colorizeJSON(collapse(rows))
	}
	switch format {
	case "ndjson":
		parts := make([]string, len(rows))
		for i, r := range rows {
			parts[i] = jsonCompact(r)
		}
		return strings.Join(parts, "\n")
	case "compact":
		return jsonCompact(collapse(rows))
	case "csv":
		return toCSV(rows)
	case "yaml":
		return strings.TrimRight(toYAML(collapse(rows), 0), "\n")
	case "xml":
		return toXML(collapse(rows))
	case "md":
		return strings.TrimRight(toMarkdown(collapse(rows)), "\n")
	case "text":
		return strings.TrimRight(toText(collapse(rows), 0), "\n")
	default: // json
		return jsonPretty(collapse(rows), 0)
	}
}

// PickFormat maps CLI flags to a format name (json default).
func PickFormat(flags map[string]bool) string {
	for _, f := range []string{"ndjson", "compact", "csv", "yaml", "xml", "md", "text"} {
		if flags[f] {
			return f
		}
	}
	return "json"
}

/* ----------------------------- JSON ----------------------------- */

// jsonString mirrors JSON.stringify string escaping (no HTML escaping, raw UTF-8).
func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(fmt.Sprintf(`\u%04x`, r))
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func scalarJSON(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case int:
		return strconv.Itoa(x)
	case string:
		return jsonString(x)
	default:
		return jsonString(fmt.Sprint(x))
	}
}

func jsonCompact(v any) string {
	if a, ok := isArray(v); ok {
		parts := make([]string, len(a))
		for i, x := range a {
			parts[i] = jsonCompact(x)
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	if m, ok := v.(map[string]any); ok {
		ks := orderedKeys(m)
		parts := make([]string, len(ks))
		for i, k := range ks {
			parts[i] = jsonString(k) + ":" + jsonCompact(m[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return scalarJSON(v)
}

func jsonPretty(v any, indent int) string {
	pad := strings.Repeat("  ", indent)
	pad1 := strings.Repeat("  ", indent+1)
	if a, ok := isArray(v); ok {
		if len(a) == 0 {
			return "[]"
		}
		parts := make([]string, len(a))
		for i, x := range a {
			parts[i] = pad1 + jsonPretty(x, indent+1)
		}
		return "[\n" + strings.Join(parts, ",\n") + "\n" + pad + "]"
	}
	if m, ok := v.(map[string]any); ok {
		ks := orderedKeys(m)
		if len(ks) == 0 {
			return "{}"
		}
		parts := make([]string, len(ks))
		for i, k := range ks {
			parts[i] = pad1 + jsonString(k) + ": " + jsonPretty(m[k], indent+1)
		}
		return "{\n" + strings.Join(parts, ",\n") + "\n" + pad + "}"
	}
	return scalarJSON(v)
}

/* ----------------------------- colored JSON ----------------------------- */

// colorizeJSON pretty-prints JSON with ANSI colour, mirroring colorizeJson in
// ts/src/tools/format.ts: keys cyan, strings green, numbers yellow, booleans
// magenta, null grey, punctuation dim — plus semantic highlight for outcome,
// source and error. Colour is forced on (an explicit --color opt-in).
func colorizeJSON(v any) string { return colorWalk(v, 0, "") }

func ansi(code, s string) string { return "\x1b[" + code + "m" + s + "\x1b[0m" }

var outcomeColor = map[string]string{
	"registered": "1;32", "free": "1;94", "reserved": "1;33",
	"premium": "1;95", "invalid": "31", "error": "1;31",
}

func colorWalk(v any, indent int, key string) string {
	pad := strings.Repeat("  ", indent)
	pad1 := strings.Repeat("  ", indent+1)
	comma := ansi("2", ",") + "\n"
	if a, ok := isArray(v); ok {
		if len(a) == 0 {
			return ansi("2", "[]")
		}
		parts := make([]string, len(a))
		for i, x := range a {
			parts[i] = pad1 + colorWalk(x, indent+1, key)
		}
		return ansi("2", "[") + "\n" + strings.Join(parts, comma) + "\n" + pad + ansi("2", "]")
	}
	if m, ok := v.(map[string]any); ok {
		ks := orderedKeys(m)
		if len(ks) == 0 {
			return ansi("2", "{}")
		}
		parts := make([]string, len(ks))
		for i, k := range ks {
			parts[i] = pad1 + ansi("36", jsonString(k)) + ansi("2", ": ") + colorWalk(m[k], indent+1, k)
		}
		return ansi("2", "{") + "\n" + strings.Join(parts, comma) + "\n" + pad + ansi("2", "}")
	}
	return colorScalar(v, key)
}

func colorScalar(v any, key string) string {
	switch x := v.(type) {
	case nil:
		return ansi("90", "null")
	case bool:
		return ansi("35", strconv.FormatBool(x))
	case float64, int:
		return ansi("33", scalarJSON(v))
	case string:
		s := jsonString(x)
		if key == "outcome" {
			if c, ok := outcomeColor[x]; ok {
				return ansi(c, s)
			}
		}
		if key == "source" {
			if x == "rdap" {
				return ansi("36", s)
			}
			return ansi("33", s)
		}
		if key == "error" {
			return ansi("31", s)
		}
		return ansi("32", s)
	}
	return ansi("32", jsonString(fmt.Sprint(v)))
}

/* ----------------------------- YAML ----------------------------- */

// reYamlNum mirrors JS !Number.isNaN(Number(s)) for our value space: an optional
// leading + or - (JS parses "+81.3…" as a number, so it must be quoted in YAML).
var reYamlNum = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$`)
var reYamlSpecial = regexp.MustCompile(`[:#\[\]{}",&*!|>%@` + "`" + `?]`)

func yamlNeedsQuote(s string) bool {
	if s == "" {
		return true
	}
	if strings.TrimSpace(s) != s {
		return true
	}
	if reYamlSpecial.MatchString(s) {
		return true
	}
	if strings.HasPrefix(s, "-") {
		return true
	}
	if strings.ContainsAny(s, "\n\t") {
		return true
	}
	switch strings.ToLower(s) {
	case "true", "false", "null", "~", "yes", "no", "on", "off":
		return true
	}
	if reYamlNum.MatchString(s) {
		return true
	}
	return false
}

func yamlScalar(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case int:
		return strconv.Itoa(x)
	case string:
		if yamlNeedsQuote(x) {
			return jsonString(x)
		}
		return x
	default:
		return fmt.Sprint(x)
	}
}

func toYAML(v any, indent int) string {
	pad := strings.Repeat("  ", indent)
	if a, ok := isArray(v); ok {
		if len(a) == 0 {
			return pad + "[]\n"
		}
		out := ""
		for _, item := range a {
			if isContainer(item) && !isEmptyContainer(item) {
				child := strings.TrimRight(toYAML(item, indent+1), "\n")
				lines := strings.Split(child, "\n")
				out += pad + "- " + lines[0][(indent+1)*2:] + "\n"
				for _, l := range lines[1:] {
					out += l + "\n"
				}
			} else {
				out += pad + "- " + yamlScalar(item) + "\n"
			}
		}
		return out
	}
	if m, ok := v.(map[string]any); ok {
		ks := orderedKeys(m)
		if len(ks) == 0 {
			return pad + "{}\n"
		}
		out := ""
		for _, k := range ks {
			val := m[k]
			if isContainer(val) && !isEmptyContainer(val) {
				out += pad + k + ":\n" + toYAML(val, indent+1)
			} else {
				out += pad + k + ": " + yamlScalar(val) + "\n"
			}
		}
		return out
	}
	return pad + yamlScalar(v) + "\n"
}

/* ----------------------------- XML ----------------------------- */

var reXMLTag = regexp.MustCompile(`^[A-Za-z_][\w.-]*$`)

func xmlEsc(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}
func xmlTag(name string) string {
	if reXMLTag.MatchString(name) {
		return name
	}
	return "item"
}
func xmlNode(tag string, v any, indent int) string {
	pad := strings.Repeat("  ", indent)
	t := xmlTag(tag)
	if v == nil {
		return pad + "<" + t + "/>"
	}
	if a, ok := isArray(v); ok {
		if len(a) == 0 {
			return pad + "<" + t + "/>"
		}
		parts := make([]string, len(a))
		for i, x := range a {
			parts[i] = xmlNode(t, x, indent)
		}
		return strings.Join(parts, "\n")
	}
	if m, ok := v.(map[string]any); ok {
		ks := orderedKeys(m)
		parts := make([]string, len(ks))
		for i, k := range ks {
			parts[i] = xmlNode(k, m[k], indent+1)
		}
		return pad + "<" + t + ">\n" + strings.Join(parts, "\n") + "\n" + pad + "</" + t + ">"
	}
	return pad + "<" + t + ">" + xmlEsc(fmt.Sprint(scalarString(v))) + "</" + t + ">"
}
func toXML(v any) string {
	head := `<?xml version="1.0" encoding="UTF-8"?>`
	if a, ok := isArray(v); ok {
		parts := make([]string, len(a))
		for i, x := range a {
			parts[i] = xmlNode("result", x, 1)
		}
		return head + "\n<results>\n" + strings.Join(parts, "\n") + "\n</results>"
	}
	return head + "\n" + xmlNode("result", v, 0)
}

/* ----------------------------- Markdown ----------------------------- */

func mdInline(v any) string {
	if v == nil {
		return "`null`"
	}
	return strings.ReplaceAll(scalarString(v), "|", "\\|")
}
func mdTitle(m map[string]any) string {
	for _, k := range []string{"domain", "query", "handle", "objectType"} {
		if v, ok := m[k]; ok && v != nil {
			return scalarString(v)
		}
	}
	return "result"
}
func allScalars(a []any) bool {
	for _, x := range a {
		if isContainer(x) {
			return false
		}
	}
	return true
}
func mdObject(m map[string]any, level int) string {
	var scalars, sections []string
	for _, k := range orderedKeys(m) {
		v := m[k]
		if a, ok := isArray(v); ok && allScalars(a) {
			cells := make([]string, len(a))
			for i, x := range a {
				cells[i] = mdInline(x)
			}
			scalars = append(scalars, "| "+k+" | "+strings.Join(cells, ", ")+" |")
		} else if a, ok := isArray(v); ok {
			parts := make([]string, len(a))
			for i, x := range a {
				if mm, ok := x.(map[string]any); ok {
					parts[i] = mdObject(mm, level+1)
				} else {
					parts[i] = mdInline(x)
				}
			}
			sections = append(sections, strings.Repeat("#", level+1)+" "+k+"\n\n"+strings.Join(parts, "\n\n"))
		} else if mm, ok := v.(map[string]any); ok {
			sections = append(sections, strings.Repeat("#", level+1)+" "+k+"\n\n"+mdObject(mm, level+1))
		} else {
			scalars = append(scalars, "| "+k+" | "+mdInline(v)+" |")
		}
	}
	var blocks []string
	if len(scalars) > 0 {
		blocks = append(blocks, "| field | value |\n| --- | --- |\n"+strings.Join(scalars, "\n"))
	}
	blocks = append(blocks, sections...)
	return strings.Join(blocks, "\n\n")
}
func toMarkdown(v any) string {
	if a, ok := isArray(v); ok {
		parts := make([]string, len(a))
		for i, x := range a {
			if mm, ok := x.(map[string]any); ok {
				parts[i] = "## " + mdTitle(mm) + "\n\n" + mdObject(mm, 2)
			} else {
				parts[i] = mdInline(x)
			}
		}
		return strings.Join(parts, "\n\n---\n\n")
	}
	if mm, ok := v.(map[string]any); ok {
		return "# " + mdTitle(mm) + "\n\n" + mdObject(mm, 1)
	}
	return mdInline(v)
}

/* ----------------------------- text ----------------------------- */

func toText(v any, indent int) string {
	pad := strings.Repeat("  ", indent)
	if a, ok := isArray(v); ok {
		if len(a) == 0 {
			return pad + "(none)\n"
		}
		out := ""
		for _, item := range a {
			if isContainer(item) {
				out += pad + "-\n" + toText(item, indent+1)
			} else {
				out += pad + "- " + scalarString(item) + "\n"
			}
		}
		return out
	}
	if m, ok := v.(map[string]any); ok {
		out := ""
		for _, k := range orderedKeys(m) {
			val := m[k]
			if isContainer(val) && !isEmptyContainer(val) {
				out += pad + k + ":\n" + toText(val, indent+1)
			} else {
				out += pad + k + ": " + scalarString(val) + "\n"
			}
		}
		return out
	}
	return pad + scalarString(v) + "\n"
}

/* ----------------------------- CSV ----------------------------- */

func flatten(m map[string]any, prefix string, out map[string]string, order *[]string) {
	for _, k := range orderedKeys(m) {
		v := m[k]
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if a, ok := isArray(v); ok {
			if allScalars(a) {
				cells := make([]string, len(a))
				for i, x := range a {
					cells[i] = scalarString(x)
				}
				setCSV(out, order, key, strings.Join(cells, "; "))
			} else {
				setCSV(out, order, key, jsonCompact(v))
			}
		} else if mm, ok := v.(map[string]any); ok {
			flatten(mm, key, out, order)
		} else {
			setCSV(out, order, key, scalarString(v))
		}
	}
}
func setCSV(out map[string]string, order *[]string, k, v string) {
	if _, seen := out[k]; !seen {
		*order = append(*order, k)
	}
	out[k] = v
}
func csvCell(s string) string {
	if strings.ContainsAny(s, "\",\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}
func toCSV(rows []any) string {
	flats := make([]map[string]string, len(rows))
	var cols []string
	seen := map[string]bool{}
	for i, r := range rows {
		f := map[string]string{}
		var order []string
		if m, ok := r.(map[string]any); ok {
			flatten(m, "", f, &order)
		} else {
			f["value"] = scalarString(r)
			order = []string{"value"}
		}
		flats[i] = f
		for _, c := range order {
			if !seen[c] {
				seen[c] = true
				cols = append(cols, c)
			}
		}
	}
	headerCells := make([]string, len(cols))
	for i, c := range cols {
		headerCells[i] = csvCell(c)
	}
	lines := []string{strings.Join(headerCells, ",")}
	for _, f := range flats {
		cells := make([]string, len(cols))
		for i, c := range cols {
			cells[i] = csvCell(f[c])
		}
		lines = append(lines, strings.Join(cells, ","))
	}
	return strings.Join(lines, "\n")
}

// scalarString stringifies a scalar the way JS String(v) would (null → "").
func scalarString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case int:
		return strconv.Itoa(x)
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

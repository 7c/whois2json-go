package engine

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Named strategies for .uk (Nominet) — the Go side of the controlled escape
// hatch. A faithful port of src/engine/strategies/uk.ts; the shared conformance
// suite verifies the two implementations agree byte-for-byte.

func ukLines(raw string) []string {
	out := []string{}
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "--") {
			out = append(out, l)
		}
	}
	return out
}

func indexPrefix(lines []string, prefix string) int {
	for i, l := range lines {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

var ukMonths = map[string]int{
	"Jan": 0, "Feb": 1, "Mar": 2, "Apr": 3, "May": 4, "Jun": 5,
	"Jul": 6, "Aug": 7, "Sep": 8, "Oct": 9, "Nov": 10, "Dec": 11,
}

func parseUKDate(s string) (time.Time, error) {
	p := strings.Split(s, "-")
	if len(p) != 3 {
		return time.Time{}, whoisErr{"uk: bad date " + s}
	}
	day, _ := strconv.Atoi(p[0])
	year, _ := strconv.Atoi(p[2])
	mon, ok := ukMonths[p[1]]
	if !ok {
		return time.Time{}, whoisErr{"uk: unknown month " + p[1]}
	}
	t := time.Date(year, time.Month(mon+1), day, 0, 0, 0, 0, time.UTC)
	if t.Year() != year || int(t.Month()) != mon+1 || t.Day() != day {
		return time.Time{}, whoisErr{"uk: invalid date " + s}
	}
	return t, nil
}

var reUKDateLine = regexp.MustCompile(`^(Registered on|Expiry date|Last updated):(.*)$`)
var reUKStatusLine = regexp.MustCompile(`^Registration status:\s*(.*)$`)
var reUKStatusHeader = regexp.MustCompile(`^Registration status:\s*`)
var reUKNs = regexp.MustCompile(`^([\w.-]+)\s*(.*)?$`)
var reUKRegistrar = regexp.MustCompile(`^Registrar:\s*(.*)$`)
var reUKTag = regexp.MustCompile(`\[Tag\s*=\s*([\w-]+)\]$`)
var reUKUrl = regexp.MustCompile(`^URL:\s*(.*)$`)

func ukDate(raw string, spec map[string]any) (any, error) {
	field, _ := spec["field"].(string)
	want := map[string]string{"registered": "Registered on", "expiry": "Expiry date", "lastUpdated": "Last updated"}[field]
	lines := ukLines(raw)
	start := indexPrefix(lines, "Relevant dates:")
	if start == -1 {
		return nil, nil
	}
	for _, line := range lines[start+1:] {
		if strings.HasPrefix(line, "Registration status:") || strings.HasPrefix(line, "Name servers:") {
			break
		}
		m := reUKDateLine.FindStringSubmatch(line)
		if m == nil || strings.TrimSpace(m[1]) != want {
			continue
		}
		dateStr := strings.TrimSpace(m[2])
		if strings.ToLower(dateStr) == "before aug-1996" {
			if field == "registered" {
				return nil, nil
			}
			return nil, whoisErr{"uk: unexpected \"before aug-1996\""}
		}
		t, err := parseUKDate(dateStr)
		if err != nil {
			return nil, err
		}
		return t.UTC().Format("2006-01-02T15:04:05.000Z07:00"), nil
	}
	return nil, nil
}

func ukStatus(raw string) (any, error) {
	lines := ukLines(raw)
	start := indexPrefix(lines, "Registration status:")
	if start == -1 {
		return nil, nil
	}
	items := []string{}
	for _, line := range lines[start+1:] {
		if strings.HasPrefix(line, "Name servers:") || strings.HasPrefix(line, "Registrar:") {
			break
		}
		if strings.Contains(line, "*** This registration has been SUSPENDED. ***") {
			items = append(items, "serverHold")
			continue
		}
		m := reUKStatusLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		text := strings.TrimSpace(m[1])
		switch {
		case text == "Registered until expiry date.":
			items = append(items, "ok")
		case text == "No longer required":
			items = append(items, "pendingDelete")
		case text == "Renewal required." || text == "No registration status listed.":
			// not a technical status
		case statusCodes[text]:
			items = append(items, text)
		default:
			return nil, whoisErr{"uk: unrecognized registration status \"" + text + "\""}
		}
	}
	headerText := strings.TrimSpace(reUKStatusHeader.ReplaceAllString(lines[start], ""))
	switch {
	case headerText == "Registered until expiry date.":
		items = append([]string{"ok"}, items...)
	case headerText == "No longer required":
		items = append([]string{"pendingDelete"}, items...)
	case strings.Contains(headerText, "SUSPENDED"):
		items = append([]string{"serverHold"}, items...)
	}
	seen := map[string]bool{}
	codes := []string{}
	for _, c := range items {
		if !seen[c] {
			seen[c] = true
			codes = append(codes, c)
		}
	}
	if len(codes) == 0 {
		return nil, nil
	}
	return codes, nil
}

func ukNameservers(raw string) any {
	lines := ukLines(raw)
	start := indexPrefix(lines, "Name servers:")
	if start == -1 {
		return nil
	}
	out := []string{}
	for _, line := range lines[start+1:] {
		if strings.HasPrefix(line, "WHOIS lookup made at") {
			break
		}
		if m := reUKNs.FindStringSubmatch(line); m != nil && m[1] != "" {
			out = append(out, m[1])
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func ukRegistrar(raw string) any {
	lines := ukLines(raw)
	i := indexPrefix(lines, "Registrar:")
	if i == -1 {
		return nil
	}
	m := reUKRegistrar.FindStringSubmatch(lines[i])
	if m == nil || m[1] == "" || strings.Contains(lines[i], "No registrar listed") {
		return nil
	}
	name := strings.TrimSpace(m[1])
	var id any = nil
	if tag := reUKTag.FindStringSubmatch(name); tag != nil {
		id = tag[1]
		name = strings.TrimSpace(strings.Replace(name, tag[0], "", 1))
	}
	var url any = nil
	if i+1 < len(lines) {
		if um := reUKUrl.FindStringSubmatch(lines[i+1]); um != nil && um[1] != "" {
			url = strings.TrimSpace(um[1])
		}
	}
	return map[string]any{"name": name, "url": url, "id": id, "email": nil, "phone": nil}
}

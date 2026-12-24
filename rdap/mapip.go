package rdap

import (
	"strconv"
	"strings"
	"time"
)

// MapIP maps a parsed RDAP IP-network object to the canonical IP result.
// Port of src/rdap/mapIp.ts.
func MapIP(query string, raw map[string]any) map[string]any {
	return map[string]any{
		"objectType":   "ip",
		"source":       "rdap",
		"query":        query,
		"handle":       strOrNil(raw["handle"]),
		"startAddress": strOrNil(raw["startAddress"]),
		"endAddress":   strOrNil(raw["endAddress"]),
		"cidr":         ipCidr(raw),
		"ipVersion":    strOrNil(raw["ipVersion"]),
		"name":         strOrNil(raw["name"]),
		"type":         strOrNil(raw["type"]),
		"country":      strOrNil(raw["country"]),
		"parentHandle": strOrNil(raw["parentHandle"]),
		"status":       statusArray(raw["status"]),
		"contacts":     contacts(raw),
		"events":       mapEvents(raw),
	}
}

func ipCidr(raw map[string]any) any {
	arr, _ := raw["cidr0_cidrs"].([]any)
	if len(arr) == 0 {
		return nil
	}
	c, _ := arr[0].(map[string]any)
	prefix := ""
	if v, ok := c["v4prefix"].(string); ok {
		prefix = v
	} else if v, ok := c["v6prefix"].(string); ok {
		prefix = v
	}
	length := ""
	if l, ok := c["length"].(float64); ok {
		length = strconv.Itoa(int(l))
	}
	return prefix + "/" + length
}

/* shared helpers for IP + ASN results */

func statusArray(v any) any {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := []string{}
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func contacts(raw map[string]any) []any {
	ents, _ := raw["entities"].([]any)
	out := []any{}
	for _, e := range ents {
		if em, ok := e.(map[string]any); ok {
			out = append(out, toContact(em))
		}
	}
	return out
}

func entityName(e map[string]any) any {
	if v := vcardField(e, "fn"); v != nil {
		return v
	}
	if v := vcardField(e, "org"); v != nil {
		return v
	}
	if h, ok := e["handle"].(string); ok {
		return h
	}
	return nil
}

func toContact(e map[string]any) map[string]any {
	src := e
	if abuse := findEntityByRole([]any{e}, "abuse"); abuse != nil {
		src = abuse
	}
	roles := []string{}
	if rs, _ := e["roles"].([]any); rs != nil {
		for _, r := range rs {
			if s, ok := r.(string); ok {
				roles = append(roles, s)
			}
		}
	}
	return map[string]any{
		"handle": strOrNil(e["handle"]),
		"name":   entityName(e),
		"email":  stripScheme(vcardField(src, "email")),
		"phone":  stripScheme(vcardField(src, "tel")),
		"roles":  roles,
	}
}

func mapEvents(raw map[string]any) []any {
	evs, _ := raw["events"].([]any)
	out := []any{}
	for _, e := range evs {
		em, _ := e.(map[string]any)
		var date any = nil
		if d, _ := em["eventDate"].(string); d != "" {
			if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(d)); err == nil {
				date = t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
			}
		}
		out = append(out, map[string]any{"action": em["eventAction"], "date": date})
	}
	return out
}

func strOrNil(v any) any {
	if s, ok := v.(string); ok {
		return s
	}
	return nil
}
func numOrNil(v any) any {
	if f, ok := v.(float64); ok {
		return f
	}
	return nil
}

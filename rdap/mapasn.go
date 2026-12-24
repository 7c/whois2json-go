package rdap

// MapASN maps a parsed RDAP autnum object to the canonical ASN result.
// Port of src/rdap/mapAsn.ts.
func MapASN(query string, raw map[string]any) map[string]any {
	return map[string]any{
		"objectType":  "asn",
		"source":      "rdap",
		"query":       query,
		"handle":      strOrNil(raw["handle"]),
		"startAutnum": numOrNil(raw["startAutnum"]),
		"endAutnum":   numOrNil(raw["endAutnum"]),
		"name":        strOrNil(raw["name"]),
		"type":        strOrNil(raw["type"]),
		"country":     strOrNil(raw["country"]),
		"status":      statusArray(raw["status"]),
		"contacts":    contacts(raw),
		"events":      mapEvents(raw),
	}
}

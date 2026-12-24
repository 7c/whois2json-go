package rdap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func canonJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// TestRdapConformance replays STATIC RDAP fixtures (raw RDAP JSON captured in
// training/rdap-baseline, expected = TS mapper output) through the Go mapper and
// asserts byte-identical canonical output.
func TestRdapConformance(t *testing.T) {
	if err := LoadCanonical("../dsl/rules.generated.json"); err != nil {
		t.Fatalf("load canonical codes: %v", err)
	}
	base := "../tests/conformance/rdap"
	tldDirs, err := os.ReadDir(base)
	if err != nil {
		t.Skipf("no rdap fixtures (%v) — run: node tests/conformance/rdap-snapshot.js", err)
	}
	for _, td := range tldDirs {
		if !td.IsDir() {
			continue
		}
		tld := td.Name()
		t.Run(tld, func(t *testing.T) {
			files, _ := os.ReadDir(filepath.Join(base, tld))
			total, mismatch := 0, 0
			for _, f := range files {
				b, _ := os.ReadFile(filepath.Join(base, tld, f.Name()))
				var fix struct {
					Domain     string         `json:"domain"`
					TLD        string         `json:"tld"`
					RdapServer string         `json:"rdapServer"`
					Rdap       map[string]any `json:"rdap"`
					Expected   json.RawMessage `json:"expected"`
				}
				if json.Unmarshal(b, &fix) != nil {
					continue
				}
				total++
				actual := MapDomain(fix.Domain, fix.TLD, fix.RdapServer, fix.Rdap)
				var exp map[string]any
				json.Unmarshal(fix.Expected, &exp)
				if canonJSON(exp) != canonJSON(actual) {
					mismatch++
					if mismatch <= 3 {
						t.Errorf("%s\n  expected: %s\n  got:      %s", fix.Domain, canonJSON(exp), canonJSON(actual))
					}
				}
			}
			if total == 0 {
				t.Skip("no fixtures")
			}
			t.Logf("%d fixtures, %d mismatch", total, mismatch)
		})
	}
}

func TestIsBlockedRdap404(t *testing.T) {
	blocked := map[string]any{
		"errorCode": float64(404),
		"notices": []any{
			map[string]any{
				"title":       "Blocked Domain",
				"description": []any{"This name has been blocked by a GlobalBlock service."},
			},
		},
	}
	if !IsBlockedRdap404(blocked) {
		t.Fatalf("expected GlobalBlock 404 body to classify as blocked/reserved")
	}
	normal := map[string]any{"errorCode": float64(404), "title": "Not Found"}
	if IsBlockedRdap404(normal) {
		t.Fatalf("expected normal 404 body not to classify as blocked")
	}
}

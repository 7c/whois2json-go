package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func canonJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// TestWhoisConformance replays the STATIC snapshot fixtures (generated from the
// TS engine) through the Go engine and asserts byte-identical canonical output.
// Static fixtures are intentional: live WHOIS data changes at any time.
func TestWhoisConformance(t *testing.T) {
	if err := LoadRules("../dsl/rules.generated.json"); err != nil {
		t.Fatalf("load rules: %v", err)
	}
	base := "../tests/conformance/whois"
	tldDirs, err := os.ReadDir(base)
	if err != nil {
		t.Skipf("no conformance fixtures (%v) — run: node tests/conformance/snapshot.js", err)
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
					Domain      string          `json:"domain"`
					WhoisServer string          `json:"whoisServer"`
					Raw         string          `json:"raw"`
					Expected    json.RawMessage `json:"expected"`
				}
				if json.Unmarshal(b, &fix) != nil {
					continue
				}
				total++

				var actual map[string]any
				if res, err := Run(fix.Domain, tld, fix.WhoisServer, fix.Raw); err != nil {
					actual = map[string]any{"threw": true}
				} else {
					actual = res
				}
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

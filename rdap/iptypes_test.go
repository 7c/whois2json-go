package rdap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestIPTypesConformance replays static IP/ASN fixtures through the Go mappers
// and asserts byte-identical canonical output vs the TS mappers.
func TestIPTypesConformance(t *testing.T) {
	for _, kind := range []string{"ip", "asn"} {
		dir := filepath.Join("../tests/conformance", kind)
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Skipf("no %s fixtures (%v)", kind, err)
			continue
		}
		t.Run(kind, func(t *testing.T) {
			total, mismatch := 0, 0
			for _, f := range files {
				b, _ := os.ReadFile(filepath.Join(dir, f.Name()))
				var fix struct {
					Query    string          `json:"query"`
					Raw      map[string]any  `json:"raw"`
					Expected json.RawMessage `json:"expected"`
				}
				if json.Unmarshal(b, &fix) != nil {
					continue
				}
				total++
				var actual map[string]any
				if kind == "ip" {
					actual = MapIP(fix.Query, fix.Raw)
				} else {
					actual = MapASN(fix.Query, fix.Raw)
				}
				var exp map[string]any
				json.Unmarshal(fix.Expected, &exp)
				if canonJSON(exp) != canonJSON(actual) {
					mismatch++
					t.Errorf("%s\n  expected: %s\n  got:      %s", fix.Query, canonJSON(exp), canonJSON(actual))
				}
			}
			t.Logf("%s: %d fixtures, %d mismatch", kind, total, mismatch)
		})
	}
}

package format

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestFormatConformance verifies the Go formatters reproduce the TS formatters
// byte-for-byte over the shared static fixtures (tests/conformance/format/).
func TestFormatConformance(t *testing.T) {
	dir := filepath.Join("..", "tests", "conformance", "format")
	raw, err := os.ReadFile(filepath.Join(dir, "input.json"))
	if err != nil {
		t.Skipf("no format fixtures (run tests/conformance/format-snapshot.js): %v", err)
	}
	var rows []any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, fmt := range []string{"json", "yaml", "xml", "md", "text", "ndjson", "compact", "csv"} {
		want, err := os.ReadFile(filepath.Join(dir, fmt+".txt"))
		if err != nil {
			t.Errorf("%s: missing fixture: %v", fmt, err)
			continue
		}
		got := FormatOutput(rows, fmt, false)
		if got != string(want) {
			t.Errorf("%s mismatch:\n--- got ---\n%s\n--- want ---\n%s", fmt, got, string(want))
		}
	}
}

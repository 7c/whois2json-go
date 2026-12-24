package lookup

import "testing"

func TestVerdict(t *testing.T) {
	cases := []struct {
		name         string
		outcome      string
		ns           []string
		inconclusive bool
		wantNsFound  bool
		wantConflict bool
		wantNote     string
	}{
		{"free + NS = conflict", "free", []string{"a.ns", "b.ns"}, false, true, true, noteFreeConflict},
		{"free + no NS = consistent", "free", nil, false, false, false, noteFreeOK},
		{"registered + NS = confirmed", "registered", []string{"a.ns"}, false, true, false, noteConfirmed},
		{"registered + no NS = inconclusive-by-dns", "registered", nil, false, false, false, noteNoNS},
		{"reserved + NS = no conflict (only free conflicts)", "reserved", []string{"a.ns"}, false, true, false, noteConfirmed},
		{"dns error = inconclusive, never conflict", "free", nil, true, false, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := verdict(c.outcome, c.ns, c.inconclusive, "SERVFAIL")
			if v["method"] != "dns-ns" {
				t.Errorf("method = %v", v["method"])
			}
			if v["nsFound"] != c.wantNsFound {
				t.Errorf("nsFound = %v, want %v", v["nsFound"], c.wantNsFound)
			}
			if v["conflict"] != c.wantConflict {
				t.Errorf("conflict = %v, want %v", v["conflict"], c.wantConflict)
			}
			if c.inconclusive {
				if note, _ := v["note"].(string); len(note) < 21 || note[:21] != "dns lookup inconclusi" {
					t.Errorf("inconclusive note = %q", v["note"])
				}
			} else if v["note"] != c.wantNote {
				t.Errorf("note = %q, want %q", v["note"], c.wantNote)
			}
			// ns is present only when found
			if _, has := v["ns"]; has != c.wantNsFound {
				t.Errorf("ns present = %v, want %v", has, c.wantNsFound)
			}
		})
	}
}

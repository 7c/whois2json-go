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

func TestNoRuleGuessesAndUnicodeDates(t *testing.T) {
	if err := LoadRules("../dsl/rules.generated.json"); err != nil {
		t.Fatalf("load rules: %v", err)
	}
	garbage := []string{
		"Too many requests, please try again later.\n",
		"502 Bad Gateway\n",
		"Too busy server\n",
		"-\n",
		"",
	}
	for tld, rule := range whoisRules {
		srv, _ := rule["expectWhoisServer"].(string)
		if srv == "" {
			srv = "whois.nic." + tld
		}
		for _, raw := range garbage {
			if res, err := Run("example."+tld, tld, srv, raw); err == nil {
				outcome, _ := res["outcome"].(string)
				if outcome == "free" || outcome == "registered" {
					t.Errorf("rule .%s guessed %q on garbage input %q", tld, outcome, raw)
				}
			}
		}
	}
	if _, err := Run("a.kr", "kr", "whois.kr", "Domain Name : a.kr\nRegistered Date : ٢٠٠٦. ٠٤. ٠٣.\n"); err == nil {
		t.Errorf("expected error for Arabic-Indic digits")
	}
	if _, err := Run("a.at", "at", "whois.nic.at", "domain: a.at\nchanged: 2024111é 19:36:02\n"); err == nil {
		t.Errorf("expected error for non-ASCII date slice")
	}

	// A13 / B6: domain names containing marker words & terms-of-use boilerplate must stay registered.
	a13Cases := [][4]string{
		{"globalblock.ac", "ac", "whois.nic.ac", "Domain Name: globalblock.ac\r\nCreation Date: 2020-01-01T00:00:00Z\r\nRegistry Expiry Date: 2027-01-01T00:00:00Z\r\n"},
		{"55000000002.de", "de", "whois.denic.de", "Domain: 55000000002.de\nStatus: connect\n"},
		{"exceeded.kr", "kr", "whois.kr", "Domain Name                 : exceeded.kr\nRegistered Date             : 2020. 01. 01.\n"},
		{"timeout.tr", "tr", "whois.trabis.gov.tr", "** Domain Name: timeout.tr\r\nCreated on..............: 2020-Jan-01.\r\n"},
		{"invalid.tw", "tw", "whois.twnic.net.tw", "Domain Name: invalid.tw\r\nRecord created on 2020-01-01 00:00:00 (UTC+8)\r\n"},
		{"erreur.tn", "tn", "whois.ati.tn", "Domain name.........: erreur.tn\nCreation date.......: 01-01-2020 00:00:00 GMT+1\n"},
		{"example.dk", "dk", "whois.punktum.dk", "Domain: example.dk\nStatus: Active\n# Terms: sending too many queries or exceeding rate limit is forbidden.\n"},
		{"example.ro", "ro", "whois.rotld.ro", "Domain Name: example.ro\nDomain Status: OK\n% Too many queries may result in a block.\n"},
		{"example.mx", "mx", "whois.mx", "Domain Name: example.mx\nCreated On: 2020-01-01\n% Too many queries may be rate limited.\n"},
	}
	for _, tc := range a13Cases {
		res, err := Run(tc[0], tc[1], tc[2], tc[3])
		if err != nil {
			t.Errorf("A13/B6 %s: unexpected err %v", tc[0], err)
			continue
		}
		if res["outcome"] != "registered" {
			t.Errorf("A13/B6 %s: got outcome %v, want registered", tc[0], res["outcome"])
		}
	}

	// A3: answer for a different domain must never be classified as registered.
	a3Mismatches := [][4]string{
		{"a.ac", "ac", "whois.nic.ac", "Domain Name: b.ac\r\nCreation Date: 2020-01-01T00:00:00Z\r\nRegistry Expiry Date: 2027-01-01T00:00:00Z\r\n"},
		{"a.de", "de", "whois.denic.de", "Domain: b.de\nStatus: connect\n"},
		{"a.tr", "tr", "whois.trabis.gov.tr", "** Domain Name: b.tr\r\nCreated on..............: 2020-Jan-01.\r\n"},
		{"a.jp", "jp", "whois.jprs.jp", "[Domain Name]                   B.JP\n"},
		{"a.cl", "cl", "whois.nic.cl", "Domain name: b.cl\nCreation date: 2020-01-01 00:00:00 CLST\n"},
		{"a.gg", "gg", "whois.gg", "Domain:\n     b.gg\n\nDomain Status:\n     Active\n"},
		{"a.kg", "kg", "whois.kg", "Domain B.KG (ACTIVE)\n"},
		{"other.xn--90a3ac", "xn--90a3ac", "whois.rnids.rs", "Domain name: 656.срб\n"},
	}
	for _, tc := range a3Mismatches {
		if res, err := Run(tc[0], tc[1], tc[2], tc[3]); err == nil && res["outcome"] == "registered" {
			t.Errorf("A3 %s: mismatched WHOIS response was classified as registered", tc[0])
		}
	}
	if res, err := Run("656.xn--90a3ac", "xn--90a3ac", "whois.rnids.rs", "Domain name: 656.срб\n"); err != nil || res["outcome"] != "registered" {
		t.Errorf("A3 IDN positive case failed: res=%v err=%v", res, err)
	}
}

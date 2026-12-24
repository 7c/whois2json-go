package engine

import (
	"strings"
	"testing"
)

const sampleRaw = "Domain Name: EXAMPLE.COM\r\n" +
	"Registrar: Foo, Inc.\r\n" +
	"Registrar Abuse Contact Phone: \r\n" + // present-but-empty → nil
	"Name Server: NS1.EXAMPLE.COM\r\n" +
	"Name Server: NS2.EXAMPLE.COM\r\n" +
	"Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\r\n"

func TestKV(t *testing.T) {
	if v := kv(sampleRaw, "Domain Name"); v == nil || *v != "EXAMPLE.COM" {
		t.Errorf("kv Domain Name = %v, want EXAMPLE.COM", v)
	}
	if v := kv(sampleRaw, "Registrar"); v == nil || *v != "Foo, Inc." {
		t.Errorf("kv Registrar = %v, want 'Foo, Inc.'", v)
	}
	// empty field must be nil, NOT bleed into the next line
	if v := kv(sampleRaw, "Registrar Abuse Contact Phone"); v != nil {
		t.Errorf("empty field should be nil, got %q", *v)
	}
	if v := kv(sampleRaw, "Nonexistent"); v != nil {
		t.Errorf("missing key should be nil, got %q", *v)
	}
}

func TestKVMulti(t *testing.T) {
	ns := kvMulti(sampleRaw, "Name Server")
	if len(ns) != 2 || ns[0] != "NS1.EXAMPLE.COM" || ns[1] != "NS2.EXAMPLE.COM" {
		t.Errorf("kvMulti Name Server = %v", ns)
	}
}

func TestTransform(t *testing.T) {
	cases := []struct {
		in   string
		ts   []string
		want string
	}{
		{"clientHold https://x", []string{"firstToken"}, "clientHold"},
		{"  Foo  ", []string{"trim"}, "Foo"},
		{"NS1.X", []string{"lower"}, "ns1.x"},
		{"ns.example.com.", []string{"stripTrailingDot"}, "ns.example.com"},
	}
	for _, c := range cases {
		if got := transform(c.in, c.ts); got != c.want {
			t.Errorf("transform(%q,%v) = %q, want %q", c.in, c.ts, got, c.want)
		}
	}
}

func TestSectionLines(t *testing.T) {
	raw := "Registrar:\n        Name: Spaceship, Inc.\n        Website: https://x\nName servers:\n        a.ns\n        b.ns\nPlease visit ..."
	// dedent ends the block at the next column-0 header
	ns := sectionLines(raw, map[string]any{"start": "Name servers:", "end": "dedent"})
	if len(ns) != 2 || strings.TrimSpace(ns[0]) != "a.ns" || strings.TrimSpace(ns[1]) != "b.ns" {
		t.Errorf("sectionLines nameservers = %q", ns)
	}
	// kv lookups scoped to the Registrar section slice
	reg := sectionLines(raw, map[string]any{"start": "Registrar:", "end": "dedent"})
	if v := kv(strings.Join(reg, "\n"), "Name"); v == nil || *v != "Spaceship, Inc." {
		t.Errorf("section kv Name = %v", v)
	}
	if sectionLines(raw, map[string]any{"start": "Nonexistent:"}) != nil {
		t.Error("missing section should be nil")
	}
}

func TestMapStatusIdentity(t *testing.T) {
	statusCodes = map[string]bool{"clientHold": true, "ok": true}
	statusMaps = map[string]map[string]string{"epp": {"active": "ok"}}
	if c, ok := mapStatus("clientHold", "epp"); !ok || c != "clientHold" {
		t.Errorf("mapStatus clientHold = %q, %v", c, ok)
	}
	if c, ok := mapStatus("active", "epp"); !ok || c != "ok" {
		t.Errorf("mapStatus active = %q, %v (want ok)", c, ok)
	}
	if _, ok := mapStatus("bogusStatus", "epp"); ok {
		t.Error("mapStatus should skip (ok=false) unknown code")
	}
}

# whois2json (Go) — Library Guide & API Examples

← Back to [README.md](README.md) · See also [CLI.md](CLI.md) · [CAPABILITIES.md](CAPABILITIES.md)

## Installation

```bash
go get github.com/7c/whois2json-go/v3
# or pin this release:
go get github.com/7c/whois2json-go/v3@v3.10.0
```

> The `dataset` package embeds `rules.generated.json` via `//go:embed`, and TLD metadata comes from `whoisserver-world-go`, so your Go binary is **100% self-contained** with zero external data files required.

## 1. Domain, IP & ASN Lookups (RDAP-first + WHOIS Fallback)

```go
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/7c/whois2json-go/v3/lookup"
)

func main() {
	// Load embedded DSL rules (pass a directory path instead of "" to override from disk):
	if err := lookup.Init(""); err != nil {
		log.Fatal(err)
	}
	lookup.SetTimeout(10 * time.Second)
	// Optional native proxy for both RDAP & WHOIS (socks4/4a/5/5h/http/https):
	// _ = lookup.SetProxy("socks5://user:pass@127.0.0.1:1080")

	// 1. Domain lookup (RDAP-first, automatic WHOIS fallback for ccTLDs like .de):
	dom, err := lookup.Perform("nic.de")
	if err != nil {
		log.Fatal(err)
	}

	// 2. Force a specific WHOIS server or RDAP base URL:
	forced, err := lookup.PerformServer("example.com", "whois.verisign-grs.com")
	if err != nil {
		log.Fatal(err)
	}

	// 3. IPv4 / IPv6 and ASN lookups (RDAP):
	ip, err := lookup.PerformIP("8.8.8.8")
	if err != nil {
		log.Fatal(err)
	}
	asn, err := lookup.PerformASN("AS15169")
	if err != nil {
		log.Fatal(err)
	}

	out, _ := json.MarshalIndent([]any{dom, forced, ip, asn}, "", "  ")
	fmt.Println(string(out))
}
```

## 2. Dry-Run Planning, URL Reduction, TLD Info & DNS Verification

```go
package main

import (
	"fmt"

	"github.com/7c/whois2json-go/v3/lookup"
)

func main() {
	_ = lookup.Init("")

	// Strip URL/path/port and reduce subdomain to registrable eTLD+1:
	host := lookup.HostFromQuery("https://www.bbc.co.uk/news") // "www.bbc.co.uk"
	dom, ok := lookup.RegistrableDomain(host)                  // "bbc.co.uk", true
	fmt.Println(dom, ok, lookup.QueryType("AS15169"))          // bbc.co.uk true asn

	// Zero-network dispatch plan:
	plan := lookup.Plan("https://www.bbc.co.uk/news")
	fmt.Println(plan["kind"], plan["domain"], plan["source"], plan["server"])

	// Inspect TLD metadata:
	if rec, found := lookup.TLDRecord("de"); found {
		fmt.Println("WHOIS servers for .de:", rec["whoisServer"])
	}

	// DNS NS cross-check (detects false-free when NS records are delegated):
	check := lookup.Verify("example.com", "free")
	fmt.Println("conflict:", check["conflict"], "note:", check["note"])
}
```

## 3. Offline Parsing (WHOIS DSL Engine & RDAP Mappers — Zero Network)

```go
package main

import (
	"fmt"

	"github.com/7c/whois2json-go/v3/dataset"
	"github.com/7c/whois2json-go/v3/engine"
	"github.com/7c/whois2json-go/v3/format"
	"github.com/7c/whois2json-go/v3/rdap"
)

func main() {
	// Load embedded compiled DSL rules directly into engine & rdap packages:
	_ = engine.LoadRulesBytes(dataset.RulesJSON)
	_ = rdap.LoadCanonicalBytes(dataset.RulesJSON)

	if engine.HasRule("de") {
		parsed, err := engine.Run("nic.de", "de", "whois.denic.de", "Domain: nic.de\nStatus: connect\n")
		if err == nil {
			// Render in canonical field order (json|compact|ndjson|csv|yaml|xml|md|text):
			fmt.Println(format.FormatOutput([]any{parsed}, "yaml", false))
		}
	}

	// Offline RFC 7483 RDAP mapping:
	// domMap := rdap.MapDomain("example.com", "com", "https://rdap.verisign.com/com/v1/", rawObj)
	// ipMap  := rdap.MapIP("8.8.8.8", rawIpObj)
	// asnMap := rdap.MapASN("AS15169", rawAsnObj)
}
```

## Package Reference

| Package | Key Exports |
| --- | --- |
| `github.com/7c/whois2json-go/v3/lookup` | `Init`, `SetTimeout`, `Perform`, `PerformServer`, `PerformIP`, `PerformASN`, `Plan`, `HostFromQuery`, `RegistrableDomain`, `QueryType`, `TLDRecord`, `Verify` |
| `github.com/7c/whois2json-go/v3/engine` | `LoadRules`, `LoadRulesBytes`, `HasRule`, `Run` |
| `github.com/7c/whois2json-go/v3/rdap` | `LoadCanonical`, `LoadCanonicalBytes`, `MapDomain`, `MapIP`, `MapASN` |
| `github.com/7c/whois2json-go/v3/format` | `FormatOutput`, `PickFormat` |
| `github.com/7c/whois2json-go/v3/dataset` | `RulesJSON` (embedded compiled DSL bundle) |

## Canonical Result Schema

All 4 language implementations produce byte-identical JSON structures conforming to `spec/output.schema.json`:

- **Domain outcomes:** `registered`, `free`, `reserved`, `premium`, `invalid`, `error`
- **Core domain fields:** `domain`, `tld`, `outcome`, `source` (`"rdap"` | `"whois"`), `whoisServer` / `rdapServer`, `status[]` (canonical RFC 8056 EPP codes), `nameservers[]`, `created`, `updated`, `expiration`, `registrar {name, url, id, email, phone, whoisServer}`
- **Extended fields (#1–#5, omitted when unavailable):** `dnssec` (bool), `handle` (registry ROID), `registrant {org, country, state}`, `registrar.whoisServer`, `transferred` (ISO-8601), `redacted` (bool)
- **IP network fields:** `objectType: "ip"`, `query`, `handle`, `name`, `cidr`, `startAddress`, `endAddress`, `ipVersion`, `type`, `country`, `status[]`, `contacts[]`, `events[]`, `source: "rdap"`
- **ASN fields:** `objectType: "asn"`, `query`, `handle`, `name`, `startAutnum`, `endAutnum`, `type`, `country`, `status[]`, `contacts[]`, `events[]`, `source: "rdap"`

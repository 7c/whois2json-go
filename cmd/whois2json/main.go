// whois2json (Go) — RDAP-first domain/IP/ASN lookup CLI, sharing the
// language-neutral rules/data with the TypeScript implementation.
//
//	go run ./cmd/whois2json nic.shop 8.8.8.8 AS15169
//	go run ./cmd/whois2json --yaml nic.shop
//	go run ./cmd/whois2json google.com --server whois.verisign-grs.com
package main

import (
	"bufio"
	"flag"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/7c/whois2json-go/v3/format"
	"github.com/7c/whois2json-go/v3/lookup"
)

func renderUsage() string {
	noColor := os.Getenv("NO_COLOR") != ""
	c := func(code, s string) string {
		if noColor {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	title := func(s string) string { return c("1;36", s) }
	head := func(s string) string { return c("1;33", s) }
	flag := func(s string) string { return c("32", s) }
	cmd := func(s string) string { return c("36", s) }
	dim := func(s string) string { return c("2", s) }
	ex := func(line string) string {
		if i := strings.Index(line, "#"); i >= 0 {
			return "  " + cmd(strings.TrimRight(line[:i], " ")) + " " + dim(line[i:])
		}
		return "  " + cmd(strings.TrimSpace(line))
	}

	return fmt.Sprintf(`%s %s

%s
  Resolves domains, IP addresses and ASNs to structured JSON. Each argument is
  auto-detected and routed:

    %s   queried over RDAP first; falls back to classic port-43 WHOIS when
             the TLD has no RDAP server or RDAP fails transiently. A 404 means
             the domain is available ("free"). ~1200 TLDs are covered via RDAP,
             plus 188 via the declarative WHOIS engine for the fallback path.
    %s  queried over RDAP (RIR data: network range, type, country, abuse).
    %s      queried over RDAP ("AS15169" or bare "15169").

  Output is JSON: a single object for one argument, or an array for several.
  Every successful result carries a "source" field: "rdap" or "whois".

%s
  %s
  %s      %s
  %s

%s
  %s   one or more of: domain (example.com), IPv4 (8.8.8.8),
            IPv6 (2001:4860:4860::8888), or ASN (AS15169 / 15169)

%s
  %s  override the server: an http(s) URL → RDAP base, else a classic
                  WHOIS host. Forces that server (no RDAP↔WHOIS fallback).
  %s     print the TLD record (whois/RDAP servers, type, IDN)
  %s    load rules.generated.json from this dir (default: embedded)
  %s         colorize JSON output (keys, values, outcome/source)
  %s           include the raw RDAP/WHOIS payload under "raw"
  %s        cross-check the outcome against DNS NS delegation; adds a
                  "verify" block and warns when a "free" domain is NS-delegated
  %s           print the resolved operation per query without network I/O
  %s         read queries from stdin (auto-enabled when piped; ignores # comments)
  %s run up to N lookups concurrently (default: 1, streams --ndjson)
  %s  filter results by outcome, EPP status, kind, or source (e.g. free,pendingDelete)
  %s annotate ageDays/expiresInDays/expiringSoon; exit 4 if any <= days
  %s  per-query network timeout in ms (default: 15000, range 500..120000)
  %s  on-disk shared JSON cache dir (reusable across TS/Go/Rust/Python CLIs)
  %s cache TTL in seconds (default: 3600)
  %s  route RDAP & WHOIS via socks4/socks4a/socks5/socks5h/http/https proxy
  %s         print a 1-line colored batch summary to stderr
  %s          output JSON, pretty-printed (default)
  %s    output JSON, single line (minified)
  %s  output newline-delimited JSON (one result per line)
  %s           output CSV (flattened columns; best for many domains)
  %s    output YAML
  %s           output XML
  %s            output Markdown
  %s    output plain indented text
  %s          show this help

%s
  %s  all lookups succeeded
  %s  partial — some queries succeeded, some errored
  %s  usage error (no arguments, unknown --tld)
  %s  all queries errored
  %s  expiry alert — one or more domains expire within --expiring <days>

%s
  %s   outcome (registered|reserved|free|premium|invalid|error), status[],
           nameservers[], created/updated/expiration, registrar{...}, source,
           and for RDAP: handle, dnssec
  %s       handle, startAddress/endAddress, cidr, ipVersion, name, type,
           country, status[], contacts[], events[]
  %s      handle, startAutnum/endAutnum, name, type, status[], contacts[], events[]

%s
%s
%s
%s
%s
%s
%s
%s
%s
%s
%s
`,
		title("whois2json"), dim("— registration data as JSON, RDAP-first (Go)"),
		head("DESCRIPTION"),
		flag("domain"), flag("IPv4/v6"), flag("ASN"),
		head("USAGE"),
		cmd("whois2json <query> [more ...] [--yaml|--xml|--md|--text|--csv|--compact|--ndjson]"),
		cmd("whois2json --tld <tld>"), dim("show the TLD record (whois + RDAP servers, type, IDN)"),
		cmd("whois2json --help"),
		head("ARGUMENTS"), flag("<query>"),
		head("OPTIONS"),
		flag("--server <uri>"), flag("--tld <tld>"), flag("--data <dir>"), flag("--color"),
		flag("--raw"), flag("--verify"), flag("--dry"),
		flag("--stdin"), flag("-j, --concurrency <N>"), flag("--only <csv>"), flag("--expiring <days>"),
		flag("--timeout <ms>"), flag("--cache <dir>"), flag("--cache-ttl <sec>"), flag("--proxy <url>"), flag("--stats"),
		flag("--json"), flag("--compact|-c"),
		flag("--ndjson|--jsonl"), flag("--csv"), flag("--yaml|--yml"), flag("--xml"),
		flag("--md"), flag("--text|--txt"), flag("--help"),
		head("EXIT CODES"), flag("0"), flag("1"), flag("2"), flag("3"), flag("4"),
		head("OUTPUT FIELDS"), flag("domain"), flag("ip"), flag("asn"),
		head("EXAMPLES"),
		ex("whois2json example.com                  # one domain (RDAP)"),
		ex("whois2json nic.shop                     # RDAP-only TLD"),
		ex("whois2json google.de                    # no RDAP → WHOIS engine fallback"),
		ex("whois2json 8.8.8.8                      # IPv4 network"),
		ex("whois2json 2001:4860:4860::8888         # IPv6 network"),
		ex("whois2json AS15169                      # ASN"),
		ex("whois2json example.com 1.1.1.1 AS13335  # mixed, returns a JSON array"),
		ex("whois2json --yaml nic.shop              # YAML output"),
		ex("whois2json --csv 8.8.8.8                # CSV output"),
		ex("whois2json google.com --server whois.verisign-grs.com  # force this WHOIS host"),
	)
}

func main() {
	// Subcommand: `whois2json serve [--listen :8080] [--cache dir] [--cache-ttl 3600] [--timeout 15000]`
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		runServe(os.Args[2:])
		return
	}

	fs := flag.NewFlagSet("whois2json", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprint(os.Stderr, renderUsage()) }

	dataDir := fs.String("data", "", "path to data/ dir")
	server := fs.String("server", "", "force RDAP base URL or WHOIS host")
	tldFlag := fs.String("tld", "", "print the TLD record")
	color := fs.Bool("color", false, "colorize JSON output")
	raw := fs.Bool("raw", false, "include the raw RDAP/WHOIS payload under \"raw\"")
	verify := fs.Bool("verify", false, "cross-check the outcome against DNS NS delegation (flags a false \"free\")")
	dry := fs.Bool("dry", false, "print the resolved operation per query without doing it (no network)")
	useStdin := fs.Bool("stdin", false, "read queries from stdin")
	jFlag := fs.Int("j", 1, "concurrent lookup workers")
	concFlag := fs.Int("concurrency", 0, "concurrent lookup workers")
	onlyFlag := fs.String("only", "", "filter results by outcome/status/kind/source (CSV)")
	expiringFlag := fs.Int("expiring", -1, "expiry alert threshold in days")
	timeoutFlag := fs.Int("timeout", 15000, "per-query network timeout in ms (500..120000)")
	cacheDirFlag := fs.String("cache", "", "on-disk shared JSON cache directory")
	cacheTTLFlag := fs.Int64("cache-ttl", 3600, "cache TTL in seconds (>= 1)")
	proxyFlag := fs.String("proxy", "", "route RDAP & WHOIS via socks4/socks4a/socks5/socks5h/http/https proxy")
	statsFlag := fs.Bool("stats", false, "print batch summary to stderr")
	help := fs.Bool("help", false, "show help")

	// format flags (aliases collapsed below)
	fmtFlags := map[string]*bool{}
	for _, name := range []string{"json", "yaml", "yml", "xml", "md", "text", "txt", "ndjson", "jsonl", "compact", "c", "csv"} {
		fmtFlags[name] = fs.Bool(name, false, "output format")
	}

	// Parse flags that may appear before/after/between operands (unlike flag.Parse).
	queries, perr := parseArgs(fs, os.Args[1:])
	if perr != nil {
		os.Exit(2)
	}
	if *help {
		fmt.Print(renderUsage())
		os.Exit(0)
	}
	concurrency := *jFlag
	if *concFlag != 0 {
		concurrency = *concFlag
	}
	if concurrency < 1 || concurrency > 64 {
		fmt.Fprintf(os.Stderr, "Invalid --concurrency/-j value: %d (must be integer 1..64)\n", concurrency)
		os.Exit(2)
	}
	// Check if --expiring was explicitly provided with a negative number
	expiringEnabled := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "expiring" {
			expiringEnabled = true
		}
	})
	if expiringEnabled && *expiringFlag < 0 {
		fmt.Fprintf(os.Stderr, "Invalid --expiring value: %d (must be integer >= 0)\n", *expiringFlag)
		os.Exit(2)
	}
	if *timeoutFlag < 500 || *timeoutFlag > 120000 {
		fmt.Fprintf(os.Stderr, "Invalid --timeout value: %d (must be integer 500..120000)\n", *timeoutFlag)
		os.Exit(2)
	}
	if *cacheTTLFlag < 1 {
		fmt.Fprintf(os.Stderr, "Invalid --cache-ttl value: %d (must be integer >= 1)\n", *cacheTTLFlag)
		os.Exit(2)
	}
	if strings.TrimSpace(*proxyFlag) != "" {
		if err := lookup.SetProxy(*proxyFlag); err != nil {
			fmt.Fprintf(os.Stderr, "Invalid --proxy value: %v\n", err)
			os.Exit(2)
		}
	}
	lookup.SetTimeout(time.Duration(*timeoutFlag) * time.Millisecond)
	var diskCache *DiskCache
	if strings.TrimSpace(*cacheDirFlag) != "" {
		diskCache = &DiskCache{Dir: strings.TrimSpace(*cacheDirFlag), TTLSec: *cacheTTLFlag}
	}
	onlySet := map[string]bool{}
	for _, tok := range strings.Split(*onlyFlag, ",") {
		t := strings.ToLower(strings.TrimSpace(tok))
		if t != "" {
			onlySet[t] = true
		}
	}

	if err := lookup.Init(*dataDir); err != nil {
		fmt.Fprintln(os.Stderr, "init:", err)
		os.Exit(2)
	}

	flags := map[string]bool{
		"yaml":    *fmtFlags["yaml"] || *fmtFlags["yml"],
		"xml":     *fmtFlags["xml"],
		"md":      *fmtFlags["md"],
		"text":    *fmtFlags["text"] || *fmtFlags["txt"],
		"ndjson":  *fmtFlags["ndjson"] || *fmtFlags["jsonl"],
		"compact": *fmtFlags["compact"] || *fmtFlags["c"],
		"csv":     *fmtFlags["csv"],
	}
	outFormat := format.PickFormat(flags)

	// --tld mode: print the TLD record (no query needed).
	if *tldFlag != "" {
		tld := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(*tldFlag), "."))
		rec, ok := lookup.TLDRecord(tld)
		if !ok {
			fmt.Fprintln(os.Stderr, "Unknown TLD:", tld)
			os.Exit(2)
		}
		fmt.Println(format.FormatOutput([]any{rec}, outFormat, *color))
		os.Exit(0)
	}

	hasDash := false
	cleanedQueries := make([]string, 0, len(queries))
	for _, q := range queries {
		if q == "-" {
			hasDash = true
		} else {
			cleanedQueries = append(cleanedQueries, q)
		}
	}
	queries = cleanedQueries
	if *useStdin || hasDash || (len(queries) == 0 && !isStdinTTY()) {
		queries = append(queries, readStdinQueries()...)
	}

	if len(queries) == 0 {
		fs.Usage()
		os.Exit(2)
	}

	started := time.Now()
	streamNdjson := outFormat == "ndjson"
	results := make([]any, len(queries))
	var mu sync.Mutex
	errs := 0
	expiringHits := 0
	cacheHits := 0
	shownCount := 0

	processOne := func(idx int, q string) {
		var rec map[string]any
		var err error
		if *dry {
			rec = lookup.Plan(q)
			if p := lookup.GetParsedProxy(); p != nil {
				rec["proxy"] = p.RedactedURL()
			}
		} else {
			now := time.Now().UTC()
			if cached, ok := diskCache.Get(q, *server, *raw, *verify); ok {
				rec = cached
				mu.Lock()
				cacheHits++
				mu.Unlock()
				if expiringEnabled && applyExpiring(rec, *expiringFlag, now) {
					mu.Lock()
					expiringHits++
					mu.Unlock()
				}
			} else {
				nowISO := now.Format("2006-01-02T15:04:05.000Z07:00")
				host := lookup.HostFromQuery(q)
				switch lookup.QueryType(host) {
				case "ip":
					rec, err = lookup.PerformIP(host)
				case "asn":
					rec, err = lookup.PerformASN(host)
				default:
					dom, ok := lookup.RegistrableDomain(host)
					if !ok {
						err = fmt.Errorf("invalid domain: %s", q)
					} else if *server != "" {
						rec, err = lookup.PerformServer(dom, *server)
					} else {
						rec, err = lookup.Perform(dom)
					}
					if err == nil && *verify {
						v := lookup.Verify(dom, fmt.Sprint(rec["outcome"]))
						rec["verify"] = v
						if c, _ := v["conflict"].(bool); c {
							fmt.Fprintf(os.Stderr, "verify: %s — %s\n", dom, v["note"])
						}
					}
				}
				if err != nil {
					rec = map[string]any{"query": q, "error": err.Error()}
				} else {
					if !*raw {
						delete(rec, "raw")
					}
					rec["time"] = nowISO
					if rec["outcome"] != "error" {
						diskCache.Set(q, *server, *raw, *verify, rec)
					}
					if expiringEnabled && applyExpiring(rec, *expiringFlag, now) {
						mu.Lock()
						expiringHits++
						mu.Unlock()
					}
				}
			}
		}

		mu.Lock()
		if err != nil {
			errs++
		}
		results[idx] = rec
		if streamNdjson && matchesOnly(rec, onlySet) {
			shownCount++
			fmt.Println(format.FormatOutput([]any{rec}, "ndjson", *color))
		}
		mu.Unlock()
	}

	if concurrency == 1 {
		for idx, q := range queries {
			processOne(idx, q)
		}
	} else {
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		for idx, q := range queries {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int, query string) {
				defer wg.Done()
				defer func() { <-sem }()
				processOne(i, query)
			}(idx, q)
		}
		wg.Wait()
	}

	if !streamNdjson {
		filtered := make([]any, 0, len(results))
		for _, item := range results {
			if m, ok := item.(map[string]any); ok && matchesOnly(m, onlySet) {
				filtered = append(filtered, item)
			}
		}
		shownCount = len(filtered)
		if len(filtered) > 0 {
			fmt.Println(format.FormatOutput(filtered, outFormat, *color))
		} else if outFormat == "json" || outFormat == "compact" {
			fmt.Println("[]")
		}
	}

	if *statsFlag {
		counts := map[string]int{}
		for _, item := range results {
			m, _ := item.(map[string]any)
			k := "ok"
			if s, ok := m["outcome"].(string); ok && s != "" {
				k = s
			} else if s, ok := m["kind"].(string); ok && s != "" {
				k = s
			} else if _, ok := m["error"]; ok {
				k = "error"
			}
			counts[k]++
		}
		keys := make([]string, 0, len(counts))
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		bParts := make([]string, 0, len(keys))
		for _, k := range keys {
			bParts = append(bParts, fmt.Sprintf("%s:%d", k, counts[k]))
		}
		parts := []string{fmt.Sprintf("%d queried (%s)", len(queries), strings.Join(bParts, " "))}
		if len(onlySet) > 0 {
			parts = append(parts, fmt.Sprintf("%d shown", shownCount))
		}
		if diskCache != nil {
			parts = append(parts, fmt.Sprintf("%d cached", cacheHits))
		}
		if expiringEnabled {
			parts = append(parts, fmt.Sprintf("%d expiring <=%dd", expiringHits, *expiringFlag))
		}
		parts = append(parts, fmt.Sprintf("%dms", time.Since(started).Milliseconds()))
		lbl := "stats:"
		if os.Getenv("NO_COLOR") == "" {
			lbl = "\x1b[1;33mstats:\x1b[0m"
		}
		fmt.Fprintf(os.Stderr, "%s %s\n", lbl, strings.Join(parts, " · "))
	}

	switch {
	case errs == 0:
		if expiringHits > 0 {
			os.Exit(4)
		}
		os.Exit(0)
	case errs == len(queries):
		os.Exit(3)
	default:
		os.Exit(1)
	}
}

func isStdinTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return true
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func readStdinQueries() []string {
	var out []string
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func matchesOnly(rec map[string]any, only map[string]bool) bool {
	if len(only) == 0 {
		return true
	}
	for _, k := range []string{"outcome", "kind", "source"} {
		if s, ok := rec[k].(string); ok && only[strings.ToLower(s)] {
			return true
		}
	}
	if _, ok := rec["error"]; ok && only["error"] {
		return true
	}
	if st, ok := rec["status"].([]string); ok {
		for _, s := range st {
			if only[strings.ToLower(s)] {
				return true
			}
		}
	} else if stAny, ok := rec["status"].([]any); ok {
		for _, x := range stAny {
			if s, ok := x.(string); ok && only[strings.ToLower(s)] {
				return true
			}
		}
	}
	return false
}

func applyExpiring(rec map[string]any, thresholdDays int, now time.Time) bool {
	if rec["outcome"] != "registered" {
		return false
	}
	expStr, ok := rec["expiration"].(string)
	if !ok || expStr == "" {
		return false
	}
	expTime, err := time.Parse(time.RFC3339Nano, expStr)
	if err != nil {
		return false
	}
	expiresInDays := int(math.Floor(expTime.Sub(now).Seconds() / 86400.0))
	if crStr, ok := rec["created"].(string); ok && crStr != "" {
		if crTime, err := time.Parse(time.RFC3339Nano, crStr); err == nil {
			rec["ageDays"] = int(math.Floor(now.Sub(crTime).Seconds() / 86400.0))
		}
	}
	rec["expiresInDays"] = expiresInDays
	soon := expiresInDays <= thresholdDays
	rec["expiringSoon"] = soon
	if soon {
		if expiresInDays < 0 {
			fmt.Fprintf(os.Stderr, "expiring: %v — EXPIRED %dd ago (%s)\n", rec["domain"], -expiresInDays, expStr)
		} else {
			fmt.Fprintf(os.Stderr, "expiring: %v — expires in %dd (%s)\n", rec["domain"], expiresInDays, expStr)
		}
	}
	return soon
}

// parseArgs collects positional operands while letting flags appear before,
// after, or between them — Go's flag.Parse otherwise stops at the first operand
// (so `whois2json nic.shop --raw` would treat --raw as a query). It re-parses the
// remainder after each operand; value-taking flags (--server X) work because each
// fs.Parse consumes them.
func parseArgs(fs *flag.FlagSet, argv []string) ([]string, error) {
	var operands []string
	for len(argv) > 0 {
		if err := fs.Parse(argv); err != nil {
			return nil, err
		}
		argv = fs.Args()
		if len(argv) == 0 {
			break
		}
		operands = append(operands, argv[0])
		argv = argv[1:]
	}
	return operands, nil
}

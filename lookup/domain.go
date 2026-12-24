package lookup

import (
	"net/url"
	"strings"

	wsw "github.com/7c/whoisserver-world-go"
)

// HostFromQuery strips a URL or host/path input down to the bare host:
//
//	https://www.snipsnip.org/test.php → www.snipsnip.org
//	www.snipsnip.org/test.php         → www.snipsnip.org
//	8.8.8.8 / AS15169 / example.com   → unchanged
//
// IP/ASN inputs (no scheme, no slash) pass through untouched.
func HostFromQuery(q string) string {
	s := strings.TrimSpace(q)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname() // strips scheme, userinfo, port, []-brackets
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	// strip a trailing :port if present (and not an IPv6 literal)
	if i := strings.LastIndex(s, ":"); i >= 0 && !strings.Contains(s, "::") && strings.Count(s, ":") == 1 {
		s = s[:i]
	}
	return s
}

// RegistrableDomain reduces a hostname to its registrable domain (eTLD+1) via
// whoisserver-world-go's ParseDomain — the same source/algorithm the TS side
// uses through the npm whoisserver-world package (incl. multi-label suffixes and
// punycode/IDN). Returns ("", false) for inputs that aren't a valid domain under
// a known TLD.
func RegistrableDomain(host string) (string, bool) {
	r, ok := wsw.ParseDomain(host)
	if !ok {
		return "", false
	}
	return r.Domain, true
}

package lookup

import (
	"net"
	"sort"
	"strings"
)

// lookupNS is a seam so tests can drive the verdict without real DNS.
var lookupNS = net.LookupNS

// Notes are identical to the TS side (ts/src/tools/verify.ts) so both languages
// produce the same verdict text.
const (
	noteFreeConflict = "free but NS-delegated — likely registered"
	noteFreeOK       = "consistent — no NS delegation"
	noteConfirmed    = "confirmed — NS-delegated"
	noteNoNS         = "no NS delegation (parked/hold/new — DNS cannot confirm)"
)

// Verify cross-checks a domain outcome against DNS NS delegation (an independent
// signal). It catches the dangerous false-positive — outcome "free" for a domain
// that is in fact NS-delegated (hence registered). Annotate-only: it never changes
// the outcome, just reports a `verify` block. NS delegation can only DISPROVE
// "free"; its absence proves nothing (registered domains may be undelegated).
func Verify(domain, outcome string) map[string]any {
	ns, inconclusive, errMsg := resolveNS(domain)
	return verdict(outcome, ns, inconclusive, errMsg)
}

func resolveNS(domain string) (ns []string, inconclusive bool, errMsg string) {
	recs, err := lookupNS(domain)
	if err != nil {
		if de, ok := err.(*net.DNSError); ok && de.IsNotFound {
			return nil, false, "" // NXDOMAIN / no NS — authoritative "absent"
		}
		return nil, true, err.Error() // SERVFAIL / timeout / etc. — inconclusive
	}
	for _, r := range recs {
		ns = append(ns, strings.TrimSuffix(strings.ToLower(r.Host), "."))
	}
	sort.Strings(ns)
	return ns, false, ""
}

// verdict is the pure decision (no DNS) — unit-tested in verify_test.go and kept
// identical to ts/src/tools/verify.ts verdictDns.
func verdict(outcome string, ns []string, inconclusive bool, errMsg string) map[string]any {
	if inconclusive {
		return map[string]any{
			"method":   "dns-ns",
			"nsFound":  false,
			"conflict": false,
			"note":     "dns lookup inconclusive: " + errMsg,
		}
	}
	nsFound := len(ns) > 0
	v := map[string]any{
		"method":   "dns-ns",
		"nsFound":  nsFound,
		"conflict": outcome == "free" && nsFound,
		"note":     noteFor(outcome, nsFound),
	}
	if nsFound {
		v["ns"] = ns
	}
	return v
}

func noteFor(outcome string, nsFound bool) string {
	switch {
	case outcome == "free" && nsFound:
		return noteFreeConflict
	case outcome == "free":
		return noteFreeOK
	case nsFound:
		return noteConfirmed
	default:
		return noteNoNS
	}
}

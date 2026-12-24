// Package dataset embeds the compiled engine rules so the binary is
// self-contained — it runs anywhere with no external data/ directory. (TLD data
// comes from the whoisserver-world-go package, which embeds its own.)
//
// rules.generated.json is a build copy of repo-root data/rules.generated.json
// (compiled by codegen/compile-rules.js), kept in sync by `make embed-data` /
// `make gen`. //go:embed cannot escape this package's dir, so it's copied here.
package dataset

import _ "embed"

//go:embed rules.generated.json
var RulesJSON []byte

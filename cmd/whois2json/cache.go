package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DiskCache is a cross-language shared JSON cache stored as <dir>/<sha256>.json.
// The key format and JSON envelope match the TypeScript, Rust, and Python CLIs byte-for-byte.
type DiskCache struct {
	Dir    string
	TTLSec int64
}

type cacheEntry struct {
	CachedAt int64          `json:"cachedAt"`
	TTLSec   int64          `json:"ttlSec"`
	Result   map[string]any `json:"result"`
}

func cacheHash(input, serverURI string, raw, verify bool) string {
	r, v := "0", "0"
	if raw {
		r = "1"
	}
	if verify {
		v = "1"
	}
	key := fmt.Sprintf("v1|%s|%s|%s|%s", strings.ToLower(strings.TrimSpace(input)), serverURI, r, v)
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func (c *DiskCache) Get(input, serverURI string, raw, verify bool) (map[string]any, bool) {
	if c == nil || c.Dir == "" {
		return nil, false
	}
	p := filepath.Join(c.Dir, cacheHash(input, serverURI, raw, verify)+".json")
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var e cacheEntry
	if err := json.Unmarshal(b, &e); err != nil || e.Result == nil {
		return nil, false
	}
	if time.Now().Unix()-e.CachedAt > c.TTLSec {
		return nil, false
	}
	out := make(map[string]any, len(e.Result))
	for k, v := range e.Result {
		out[k] = v
	}
	return out, true
}

func (c *DiskCache) Set(input, serverURI string, raw, verify bool, result map[string]any) {
	if c == nil || c.Dir == "" || result == nil {
		return
	}
	_ = os.MkdirAll(c.Dir, 0o755)
	p := filepath.Join(c.Dir, cacheHash(input, serverURI, raw, verify)+".json")
	e := cacheEntry{
		CachedAt: time.Now().Unix(),
		TTLSec:   c.TTLSec,
		Result:   result,
	}
	if b, err := json.Marshal(e); err == nil {
		_ = os.WriteFile(p, b, 0o644)
	}
}

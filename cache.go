// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/x509"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/cpu"
)

type cacheEntry struct {
	refs atomic.Int64
	cert *x509.Certificate
}

const certCacheShards = 16

type certCacheShard struct {
	mu      sync.RWMutex
	entries map[string]*cacheEntry
	_       cpu.CacheLinePad
}

// certCache implements an intern table for reference counted x509.Certificates,
// implemented in a similar fashion to BoringSSL's CRYPTO_BUFFER_POOL. This
// allows for a single x509.Certificate to be kept in memory and referenced from
// multiple Conns. Returned references should not be mutated by callers. Certificates
// are still safe to use after they are removed from the cache.
//
// Using 16 RWMutex-guarded map[string]*cacheEntry shards instead of sync.Map
// restores Go's zero-alloc m[string(der)] compiler optimization for lookups and
// deletions, avoiding ~4.5 KiB DER string heap allocations on every cache hit.
type certCache struct {
	shards [certCacheShards]certCacheShard
}

var globalCertCache = new(certCache)

func certCacheShardIdxBytes(der []byte) int {
	// The trailing bytes of an X.509 DER certificate are its cryptographic
	// signature, which is uniformly distributed across distinct certificates.
	var h uint32 = 2166136261
	start := len(der) - 16
	if start < 0 {
		start = 0
	}
	for i := start; i < len(der); i++ {
		h ^= uint32(der[i])
		h *= 16777619
	}
	return int(h & (certCacheShards - 1))
}

func certCacheShardIdxString(der string) int {
	var h uint32 = 2166136261
	start := len(der) - 16
	if start < 0 {
		start = 0
	}
	for i := start; i < len(der); i++ {
		h ^= uint32(der[i])
		h *= 16777619
	}
	return int(h & (certCacheShards - 1))
}

// Load looks up a DER-encoded certificate key (used by tests).
func (cc *certCache) Load(key string) (any, bool) {
	s := &cc.shards[certCacheShardIdxString(key)]
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return e, true
}

// Store inserts or overwrites a cache entry for key (used by tests).
func (cc *certCache) Store(key string, val any) {
	e := val.(*cacheEntry)
	s := &cc.shards[certCacheShardIdxString(key)]
	s.mu.Lock()
	if s.entries == nil {
		s.entries = make(map[string]*cacheEntry)
	}
	s.entries[key] = e
	s.mu.Unlock()
}

// certHandles batches the cache references held by a single Conn or
// SessionState. A single finalizer releases every reference at once when the
// owner becomes unreachable, instead of the upstream per-certificate finalizer.
//
// inline holds up to 4 certificate entries directly inside the struct so typical
// TLS certificate chains (1-4 certs) require zero separate slice allocations.
type certHandles struct {
	cache    *certCache
	entries  []*cacheEntry
	inline   [4]*cacheEntry
	released bool
}

// newCertHandles returns an empty batch whose finalizer is armed immediately,
// so that references added to it are released even if the owner returns early
// on an error path.
func (cc *certCache) newCertHandles() *certHandles {
	h := &certHandles{cache: cc}
	h.entries = h.inline[:0]
	runtime.SetFinalizer(h, (*certHandles).release)
	return h
}

// add takes a reference on e and records it for release.
func (h *certHandles) add(e *cacheEntry) {
	e.refs.Add(1)
	h.entries = append(h.entries, e)
}

// release decrements every reference and evicts entries whose refcount reaches
// zero. It is idempotent so it can safely run both as an explicit cleanup and
// as the finalizer target.
func (h *certHandles) release() {
	if h == nil || h.released {
		return
	}
	h.released = true
	for _, e := range h.entries {
		if e.refs.Add(-1) == 0 {
			h.cache.evict(e)
		}
	}
	clear(h.entries)
	h.entries = nil
}

// evict removes a cacheEntry from the cache only if it is still the active
// entry for its DER key.
func (cc *certCache) evict(e *cacheEntry) {
	der := e.cert.Raw
	s := &cc.shards[certCacheShardIdxBytes(der)]
	s.mu.Lock()
	if s.entries[string(der)] == e {
		delete(s.entries, string(der))
	}
	s.mu.Unlock()
}

// newCert returns a x509.Certificate parsed from der, interned in the cache. If
// there is already a copy of the certificate in the cache, the cached copy is
// returned. The returned cacheEntry does NOT take a reference by itself; the
// caller must call certHandles.add on it to take (and later release) the
// reference. The parsed certificate is accessed via entry.cert and must not be
// mutated.
func (cc *certCache) newCert(der []byte) (*cacheEntry, error) {
	s := &cc.shards[certCacheShardIdxBytes(der)]
	s.mu.RLock()
	entry := s.entries[string(der)]
	s.mu.RUnlock()
	if entry != nil {
		return entry, nil
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	entry = &cacheEntry{cert: cert}
	s.mu.Lock()
	if s.entries == nil {
		s.entries = make(map[string]*cacheEntry)
	}
	if existing := s.entries[string(der)]; existing != nil {
		s.mu.Unlock()
		return existing, nil
	}
	s.entries[string(der)] = entry
	s.mu.Unlock()
	return entry, nil
}

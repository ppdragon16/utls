// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"encoding/pem"
	"fmt"
	"runtime"
	"testing"
	"time"
)

func TestCertCache(t *testing.T) {
	cc := certCache{}
	p, _ := pem.Decode([]byte(rsaCertPEM))
	if p == nil {
		t.Fatal("Failed to decode certificate")
	}

	certA, err := cc.newCert(p.Bytes)
	if err != nil {
		t.Fatalf("newCert failed: %s", err)
	}
	certB, err := cc.newCert(p.Bytes)
	if err != nil {
		t.Fatalf("newCert failed: %s", err)
	}
	if certA.cert != certB.cert {
		t.Fatal("newCert returned a unique reference for a duplicate certificate")
	}

	// newCert atomically takes a reference under the shard lock so concurrent
	// eviction cannot drop the entry before the caller attaches a handle.
	if entry, ok := cc.Load(string(p.Bytes)); !ok {
		t.Fatal("cache does not contain expected entry")
	} else if refs := entry.(*cacheEntry).refs.Load(); refs != 2 {
		t.Fatalf("unexpected number of references after two newCert calls: got %d, want 2", refs)
	}

	handlesA := cc.newCertHandles()
	handlesA.addOwned(certA)
	handlesB := cc.newCertHandles()
	handlesB.addOwned(certB)

	timeoutRefCheck := func(t *testing.T, key string, count int64) {
		t.Helper()
		c := time.After(4 * time.Second)
		for {
			select {
			case <-c:
				t.Fatal("timed out waiting for expected ref count")
			default:
				e, ok := cc.Load(key)
				if !ok && count != 0 {
					t.Fatal("cache does not contain expected key")
				} else if count == 0 && !ok {
					return
				}

				if e.(*cacheEntry).refs.Load() == count {
					return
				}
			}
		}
	}

	// Releasing handle A drops the refcount to 1, but the entry stays cached.
	handlesA.release()
	timeoutRefCheck(t, string(p.Bytes), 1)

	// Releasing handle B drops the refcount to 0 and evicts the entry.
	handlesB.release()
	timeoutRefCheck(t, string(p.Bytes), 0)
}

func TestCertCacheFinalizerReleases(t *testing.T) {
	cc := certCache{}
	p, _ := pem.Decode([]byte(rsaCertPEM))
	if p == nil {
		t.Fatal("Failed to decode certificate")
	}

	cert, err := cc.newCert(p.Bytes)
	if err != nil {
		t.Fatalf("newCert failed: %s", err)
	}

	handles := cc.newCertHandles()
	handles.addOwned(cert)

	// Drop the only reference; the batch finalizer must decrement the refcount
	// and evict the entry once it runs.
	runtime.KeepAlive(handles)
	handles = nil
	runtime.GC()

	c := time.After(4 * time.Second)
	for {
		select {
		case <-c:
			t.Fatal("timed out waiting for the finalizer to evict the entry")
		default:
			if _, ok := cc.Load(string(p.Bytes)); !ok {
				return
			}
			runtime.GC()
		}
	}
}

func TestCertCacheNoLeakOnOversizedRSA(t *testing.T) {
	testCert, _ := pem.Decode([]byte(largeRSAKeyCertPEM))
	if testCert == nil {
		t.Fatal("failed to decode largeRSAKeyCertPEM")
	}
	c := &Conn{conn: &discardConn{}, config: testConfig.Clone()}
	if err := c.verifyServerCertificate([][]byte{testCert.Bytes}); err == nil {
		t.Fatal("expected oversized RSA certificate to be rejected")
	}
	if _, ok := globalCertCache.Load(string(testCert.Bytes)); ok {
		t.Fatal("rejected oversized RSA certificate leaked in globalCertCache")
	}
}

func TestCertCacheBypassWhenSkipVerifyAndTicketsDisabled(t *testing.T) {
	p, _ := pem.Decode([]byte(rsaCertPEM))
	if p == nil {
		t.Fatal("failed to decode rsaCertPEM")
	}

	// Ensure clean baseline for this test cert.
	key := string(p.Bytes)
	if _, ok := globalCertCache.Load(key); ok {
		t.Fatalf("test cert unexpectedly already in globalCertCache")
	}

	// Both InsecureSkipVerify and SessionTicketsDisabled: bypass globalCertCache.
	cBypass := &Conn{
		conn: &discardConn{},
		config: &Config{
			InsecureSkipVerify:     true,
			SessionTicketsDisabled: true,
		},
	}
	if err := cBypass.verifyServerCertificate([][]byte{p.Bytes}); err != nil {
		t.Fatalf("verifyServerCertificate bypass: %v", err)
	}
	if len(cBypass.peerCertificates) != 1 || cBypass.activeCertHandles != nil {
		t.Fatalf("unexpected bypass state: peers=%d handles=%v", len(cBypass.peerCertificates), cBypass.activeCertHandles)
	}
	if _, ok := globalCertCache.Load(key); ok {
		t.Fatal("bypassed cert unexpectedly inserted into globalCertCache")
	}

	// Only InsecureSkipVerify (tickets enabled): still uses globalCertCache.
	cCached := &Conn{
		conn: &discardConn{},
		config: &Config{
			InsecureSkipVerify:     true,
			SessionTicketsDisabled: false,
		},
	}
	if err := cCached.verifyServerCertificate([][]byte{p.Bytes}); err != nil {
		t.Fatalf("verifyServerCertificate cached: %v", err)
	}
	if cCached.activeCertHandles == nil {
		t.Fatal("expected activeCertHandles when SessionTicketsDisabled is false")
	}
	if _, ok := globalCertCache.Load(key); !ok {
		t.Fatal("expected cert to be cached when SessionTicketsDisabled is false")
	}
	cCached.activeCertHandles.release()
	runtime.SetFinalizer(cCached.activeCertHandles, nil)
	cCached.activeCertHandles = nil
}

func TestCertCacheEvictCompareAndDelete(t *testing.T) {
	cc := certCache{}
	p, _ := pem.Decode([]byte(rsaCertPEM))
	if p == nil {
		t.Fatal("failed to decode certificate")
	}
	oldEntry, err := cc.newCert(p.Bytes)
	if err != nil {
		t.Fatalf("newCert: %v", err)
	}
	// Simulate oldEntry being replaced by a newer entry for the same DER key.
	newEntry := &cacheEntry{cert: oldEntry.cert}
	newEntry.refs.Store(1)
	cc.Store(string(p.Bytes), newEntry)

	// Evicting the stale entry (refs=0) must not remove the replacement entry.
	oldEntry.refs.Store(0)
	cc.evict(oldEntry)
	got, ok := cc.Load(string(p.Bytes))
	if !ok || got.(*cacheEntry) != newEntry {
		t.Fatal("evicting stale cacheEntry deleted replacement entry")
	}

	// Evicting an active entry whose refcount is > 0 must be a no-op.
	cc.evict(newEntry)
	got, ok = cc.Load(string(p.Bytes))
	if !ok || got.(*cacheEntry) != newEntry {
		t.Fatal("evict deleted live cacheEntry with refs > 0")
	}
}

func TestCertCacheHitZeroAllocs(t *testing.T) {
	cc := certCache{}
	p, _ := pem.Decode([]byte(rsaCertPEM))
	if p == nil {
		t.Fatal("failed to decode certificate")
	}
	entry, err := cc.newCert(p.Bytes)
	if err != nil {
		t.Fatalf("newCert: %v", err)
	}
	h := cc.newCertHandles()
	h.addOwned(entry)
	defer h.release()

	if allocs := testing.AllocsPerRun(100, func() {
		got, err := cc.newCert(p.Bytes)
		if err != nil || got != entry {
			t.Fatalf("unexpected hit result: %v, %v", got, err)
		}
		got.refs.Add(-1)
	}); allocs != 0 {
		t.Errorf("certCache.newCert hit allocs = %.1f, want 0", allocs)
	}
}

func BenchmarkCertCache(b *testing.B) {
	p, _ := pem.Decode([]byte(rsaCertPEM))
	if p == nil {
		b.Fatal("Failed to decode certificate")
	}

	cc := certCache{}
	b.ReportAllocs()
	b.ResetTimer()
	// newCert itself must not allocate after the first call (intern + no handle),
	// and taking/releasing references must not allocate either.
	for extra := 0; extra < 4; extra++ {
		b.Run(fmt.Sprint(extra), func(b *testing.B) {
			handles := make([]*certHandles, extra+1)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for j := 0; j < extra+1; j++ {
					cert, err := cc.newCert(p.Bytes)
					if err != nil {
						b.Fatal(err)
					}
					handles[j] = cc.newCertHandles()
					handles[j].addOwned(cert)
				}
				for j := 0; j < extra+1; j++ {
					handles[j].release()
				}
				runtime.GC()
			}
		})
	}
}

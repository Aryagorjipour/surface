package connector

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFedSourceLimitBeforeVerify(t *testing.T) {
	limits := NewFedLimits(1000, 1000)
	limits.SetSourceAllow(2)
	node := startFedNode(t, "", "", limits)

	path := "/fed/v1/peers/" + testPeerKey("fed-src")
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "203.0.113.9:4000"
		req.Header.Set(fedHeaderVersion, fedVersion)
		rec := httptest.NewRecorder()
		node.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("under limit %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}

	huge := strings.Repeat("x", 64<<10)
	req := httptest.NewRequest(http.MethodPost, "/fed/v1/connect", bytes.NewReader([]byte(huge)))
	req.RemoteAddr = "203.0.113.9:4001"
	req.Header.Set(fedHeaderVersion, fedVersion)
	req.Header.Set(fedHeaderOrigin, node.orig)
	req.Header.Set(fedHeaderKey, node.pub)
	req.Header.Set(fedHeaderTimestamp, "1")
	req.Header.Set(fedHeaderSig, "aaaa")
	rec := httptest.NewRecorder()
	node.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over limit: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "request too large") {
		t.Fatalf("body was read before the source cap: %s", rec.Body.String())
	}

	other := httptest.NewRequest(http.MethodGet, path, nil)
	other.RemoteAddr = "2001:db8:1:2::1"
	other.Header.Set(fedHeaderVersion, fedVersion)
	otherRec := httptest.NewRecorder()
	node.mux.ServeHTTP(otherRec, other)
	if otherRec.Code != http.StatusUnauthorized {
		t.Fatalf("other source: %d %s", otherRec.Code, otherRec.Body.String())
	}

	same64 := httptest.NewRequest(http.MethodGet, path, nil)
	same64.RemoteAddr = "[2001:db8:1:2::abcd]:9"
	same64.Header.Set(fedHeaderVersion, fedVersion)
	same64Rec := httptest.NewRecorder()
	node.mux.ServeHTTP(same64Rec, same64)
	if same64Rec.Code != http.StatusUnauthorized {
		t.Fatalf("same /64 first: %d %s", same64Rec.Code, same64Rec.Body.String())
	}
	same64b := httptest.NewRequest(http.MethodGet, path, nil)
	same64b.RemoteAddr = "[2001:db8:1:2::ffff]:9"
	same64b.Header.Set(fedHeaderVersion, fedVersion)
	same64bRec := httptest.NewRecorder()
	node.mux.ServeHTTP(same64bRec, same64b)
	if same64bRec.Code != http.StatusTooManyRequests {
		t.Fatalf("same /64 over limit: %d %s", same64bRec.Code, same64bRec.Body.String())
	}
}

func TestFedSourceMapDoesNotEvictThrottledID(t *testing.T) {
	limits := NewFedLimits(1000, 1000)
	limits.SetSourceAllow(5)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	limits.now = func() time.Time { return now }

	victim := SourceHost("[::1]:1")
	for i := 0; i < 5; i++ {
		if !limits.AllowSource(victim) {
			t.Fatalf("victim request %d refused", i)
		}
	}
	if limits.AllowSource(victim) {
		t.Fatal("victim was not throttled")
	}

	now = now.Add(time.Millisecond)
	for i := 0; i < maxLimitEntries; i++ {
		if !limits.AllowSource(testSlash64(i + 1)) {
			t.Fatalf("other /64 %d refused", i)
		}
		now = now.Add(time.Millisecond)
	}
	if limits.AllowSource(victim) {
		t.Fatal("throttled victim was admitted after cap-many other ids")
	}
	limits.mu.Lock()
	_, kept := limits.sources[victim]
	n := len(limits.sources)
	limits.mu.Unlock()
	if !kept {
		t.Fatal("throttled victim was evicted")
	}
	if n != maxLimitEntries {
		t.Fatalf("fed source map size %d", n)
	}
}

func TestFedSourceMapFullEvictableAdmitsNewID(t *testing.T) {
	limits := NewFedLimits(1000, 1000)
	limits.SetSourceAllow(5)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	limits.now = func() time.Time { return now }

	for i := 0; i < maxLimitEntries; i++ {
		if !limits.AllowSource(testSlash64(i + 1)) {
			t.Fatalf("source %d refused before the cap", i)
		}
		now = now.Add(time.Millisecond)
	}
	fresh := testSlash64(maxLimitEntries + 1)
	if !limits.AllowSource(fresh) {
		t.Fatal("new source refused when the map had evictable entries")
	}
	limits.mu.Lock()
	n := len(limits.sources)
	_, keptOldest := limits.sources[testSlash64(1)]
	_, keptNew := limits.sources[fresh]
	limits.mu.Unlock()
	if n != maxLimitEntries {
		t.Fatalf("fed source map grew to %d", n)
	}
	if keptOldest {
		t.Fatal("oldest evictable source survived the cap")
	}
	if !keptNew {
		t.Fatal("new source was not stored")
	}
}

func TestFedSourceMapFullThrottledRefusesUntilWindow(t *testing.T) {
	limits := NewFedLimits(1000, 1000)
	limits.SetSourceAllow(1)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	limits.now = func() time.Time { return now }

	for i := 0; i < maxLimitEntries; i++ {
		if !limits.AllowSource(testSlash64(i + 1)) {
			t.Fatalf("source %d refused before the cap", i)
		}
	}
	fresh := testSlash64(maxLimitEntries + 1)
	if limits.AllowSource(fresh) {
		t.Fatal("new source admitted while every entry was throttled")
	}
	limits.mu.Lock()
	n := len(limits.sources)
	_, stored := limits.sources[fresh]
	limits.mu.Unlock()
	if n != maxLimitEntries {
		t.Fatalf("refused source changed map size to %d", n)
	}
	if stored {
		t.Fatal("refused source occupied a slot")
	}

	now = now.Add(window)
	if limits.AllowSource(fresh) {
		t.Fatal("new source admitted while stamps were still inside the window")
	}
	now = now.Add(time.Nanosecond)
	if !limits.AllowSource(fresh) {
		t.Fatal("new source refused after the window ended")
	}
}

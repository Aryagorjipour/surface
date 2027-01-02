package connector

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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

package connector

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func redisEncKey() []byte {
	return bytes.Repeat([]byte{4}, 32)
}

func TestClassifyRedis(t *testing.T) {
	off, err := ClassifyRedis("", "")
	if err != nil || off {
		t.Fatalf("empty address: on=%v err=%v", off, err)
	}
	off, err = ClassifyRedis("  ", "  ")
	if err != nil || off {
		t.Fatalf("blank address: on=%v err=%v", off, err)
	}

	for _, mode := range []string{"", "on", " ON ", "On"} {
		got, err := ClassifyRedis(mode, "redis:6379")
		if err != nil || !got {
			t.Fatalf("mode %q redis:6379: on=%v err=%v", mode, got, err)
		}
	}

	got, err := ClassifyRedis("off", "redis:6379")
	if err != nil || got {
		t.Fatalf("off with address: on=%v err=%v", got, err)
	}
	got, err = ClassifyRedis(" OFF ", "cache:6379")
	if err != nil || got {
		t.Fatalf("OFF with address: on=%v err=%v", got, err)
	}

	_, err = ClassifyRedis("on", "")
	if err == nil || !strings.Contains(err.Error(), "SURFACE_REDIS") || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("on with empty address: %v", err)
	}
	_, err = ClassifyRedis("on", "  ")
	if err == nil || !strings.Contains(err.Error(), "SURFACE_REDIS") {
		t.Fatalf("on with blank address: %v", err)
	}

	_, err = ClassifyRedis("maybe", "redis:6379")
	if err == nil || !strings.Contains(err.Error(), "SURFACE_REDIS") || strings.Contains(err.Error(), "maybe") {
		t.Fatalf("invalid mode: %v", err)
	}
}

func TestOpenCacheHonorsRedisMode(t *testing.T) {
	ctx := context.Background()
	key := redisEncKey()

	cache, err := OpenCache(ctx, "", "", "", key)
	if err != nil || cache != nil {
		t.Fatalf("default off: cache=%v err=%v", cache, err)
	}
	cache, err = OpenCache(ctx, "off", "redis:6379", "secret", key)
	if err != nil || cache != nil {
		t.Fatalf("explicit off: cache=%v err=%v", cache, err)
	}
	_, err = OpenCache(ctx, "on", "", "secret", key)
	if err == nil || !strings.Contains(err.Error(), "SURFACE_REDIS") {
		t.Fatalf("on without address: %v", err)
	}
	_, err = OpenCache(ctx, "maybe", "redis:6379", "secret", key)
	if err == nil || !strings.Contains(err.Error(), "SURFACE_REDIS") || strings.Contains(err.Error(), "maybe") {
		t.Fatalf("invalid mode: %v", err)
	}

	cache, err = OpenCache(ctx, "on", "redis:6379", "secret", key)
	if cache == nil && err == nil {
		t.Fatal("redis:6379 with SURFACE_REDIS=on was treated as off")
	}
	if cache != nil {
		_ = cache.Close()
	}
	cache, err = OpenCache(ctx, "", "redis:6379", "secret", key)
	if cache == nil && err == nil {
		t.Fatal("redis:6379 with SURFACE_REDIS unset was treated as off")
	}
	if cache != nil {
		_ = cache.Close()
	}
}

func TestRedisExpiry(t *testing.T) {
	addr := os.Getenv("SURFACE_TEST_REDIS")
	if addr == "" {
		t.Skip("SURFACE_TEST_REDIS unset")
	}
	cache := NewRedis(addr, "", redisEncKey())
	ctx := context.Background()
	if err := cache.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cache.Close(); err != nil {
			t.Error(err)
		}
	})

	store := testStore(t)
	h := newTestHandlers(store, cache, slog.New(slog.DiscardHandler))
	h.SetLifetime(time.Second)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	target := "redis-target-" + suffix
	callerA := "redis-caller-a-" + suffix
	callerB := "redis-caller-b-" + suffix
	staleKey := "redis-stale-" + suffix
	staleAddr := "198.51.100.8:8"
	t.Cleanup(func() {
		_ = cache.client.Del(ctx, "pending:"+target, "peer:"+staleKey).Err()
	})

	rec := postMux(mux, "/peers", peerJSON(target, "203.0.113.20:20", "available"))
	if rec.Code != http.StatusOK {
		t.Fatalf("register target %d %s", rec.Code, rec.Body.String())
	}
	rec = postMux(mux, "/peers", peerJSON(callerA, "203.0.113.21:21", "available"))
	if rec.Code != http.StatusOK {
		t.Fatalf("register caller %d %s", rec.Code, rec.Body.String())
	}
	rec = postMux(mux, "/peers", peerJSON(callerB, "203.0.113.22:22", "available"))
	if rec.Code != http.StatusOK {
		t.Fatalf("register second caller %d %s", rec.Code, rec.Body.String())
	}

	idA := mustConnect(t, mux, callerA, target, "203.0.113.21:21")
	t.Cleanup(func() { _ = cache.client.Del(ctx, "req:"+idA).Err() })
	h.SetLifetime(30 * time.Second)
	idB := mustConnect(t, mux, callerB, target, "203.0.113.22:22")
	t.Cleanup(func() { _ = cache.client.Del(ctx, "req:"+idB).Err() })

	time.Sleep(1200 * time.Millisecond)

	n, err := cache.client.Exists(ctx, "req:"+idA).Result()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("req key for the 1s request is still present")
	}
	n, err = cache.client.Exists(ctx, "req:"+idB).Result()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("req key inside the 30s lifetime is missing")
	}
	ids, err := cache.PendingIDs(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	if containsID(ids, idA) || !containsID(ids, idB) {
		t.Fatalf("pending set %#v", ids)
	}

	rec = postMux(mux, "/requests/"+idB+"/accept", "")
	requireAccepted(t, rec)
	ttl, err := cache.client.TTL(ctx, "req:"+idB).Result()
	if err != nil {
		t.Fatal(err)
	}
	if ttl < 20*time.Second || ttl > 40*time.Second {
		t.Fatalf("accepted ttl %s, want about 30s", ttl)
	}

	h.SetSilenceWindow(5 * time.Second)
	old := time.Now().Add(-time.Hour).Unix()
	if err := cache.SetPeer(ctx, staleKey, peerResponse{Key: staleKey, Address: staleAddr, State: "available"}, old, time.Minute); err != nil {
		t.Fatal(err)
	}
	rec = getReq(mux, "/peers/"+staleKey, "")
	requirePhrase(t, rec, http.StatusNotFound, "not found")
	if strings.Contains(rec.Body.String(), staleAddr) {
		t.Fatalf("lookup returned stale cache address %s", rec.Body.String())
	}
	n, err = cache.client.Exists(ctx, "peer:"+staleKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("stale peer cache key was not deleted")
	}
}

func TestConnectDropsStalePeerCache(t *testing.T) {
	addr := os.Getenv("SURFACE_TEST_REDIS")
	if addr == "" {
		t.Skip("SURFACE_TEST_REDIS unset")
	}
	cache := NewRedis(addr, "", redisEncKey())
	ctx := context.Background()
	if err := cache.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cache.Close(); err != nil {
			t.Error(err)
		}
	})

	store := testStore(t)
	capture := &slogCapture{}
	h := newTestHandlers(store, cache, slog.New(capture))
	var now time.Time
	now = time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	h.SetNow(func() time.Time { return now })
	h.SetSilenceWindow(time.Second)
	h.SetLifetime(time.Hour)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	staleKey := "connect-stale-" + suffix
	freshKey := "connect-fresh-" + suffix
	const (
		staleAddr = "203.0.113.77:77"
		fromAddr  = "203.0.113.99:99"
	)
	t.Cleanup(func() {
		_ = cache.client.Del(ctx, "peer:"+staleKey, "peer:"+freshKey, "pending:"+freshKey).Err()
	})

	rec := postMux(mux, "/peers", peerJSON(staleKey, staleAddr, "available"))
	if rec.Code != http.StatusOK {
		t.Fatalf("register stale %d %s", rec.Code, rec.Body.String())
	}
	rec = getReq(mux, "/peers/"+staleKey, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("lookup stale %d %s", rec.Code, rec.Body.String())
	}
	n, err := cache.client.Exists(ctx, "peer:"+staleKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("fresh lookup did not cache the peer")
	}

	now = now.Add(2 * time.Second)
	rec = postMux(mux, "/peers", peerJSON("connect-caller", fromAddr, "available"))
	if rec.Code != http.StatusOK {
		t.Fatalf("register caller %d %s", rec.Code, rec.Body.String())
	}
	rec = postMux(mux, "/connect", connectJSON("connect-caller", staleKey, fromAddr))
	requirePhrase(t, rec, http.StatusNotFound, "target not found")
	if strings.Contains(rec.Body.String(), staleAddr) || strings.Contains(rec.Body.String(), staleKey) {
		t.Fatalf("connect body %s", rec.Body.String())
	}
	if len(h.byID) != 0 {
		t.Fatal("connect to a stale peer stored a request")
	}
	n, err = cache.client.Exists(ctx, "peer:"+staleKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("connect left the stale peer cache key")
	}
	for _, record := range capture.all() {
		text := recordText(record)
		if strings.Contains(text, staleKey) || strings.Contains(text, staleAddr) || strings.Contains(text, fromAddr) {
			t.Fatalf("connect log included a private value: %s", text)
		}
	}

	rec = postMux(mux, "/peers", peerJSON(freshKey, "203.0.113.78:78", "available"))
	if rec.Code != http.StatusOK {
		t.Fatalf("register fresh %d %s", rec.Code, rec.Body.String())
	}
	rec = getReq(mux, "/peers/"+freshKey, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("lookup fresh %d %s", rec.Code, rec.Body.String())
	}
	rec = postMux(mux, "/connect", connectJSON("connect-caller", freshKey, "203.0.113.1:1"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("fresh connect %d %s", rec.Code, rec.Body.String())
	}
	n, err = cache.client.Exists(ctx, "peer:"+freshKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("connect deleted a fresh peer cache key")
	}
}

func TestRedisRestart(t *testing.T) {
	addr := os.Getenv("SURFACE_TEST_REDIS")
	if addr == "" {
		t.Skip("SURFACE_TEST_REDIS unset")
	}
	cache := NewRedis(addr, "", redisEncKey())
	ctx := context.Background()
	if err := cache.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cache.Close(); err != nil {
			t.Error(err)
		}
	})

	store := testStore(t)
	const life = time.Minute
	now := time.Date(2026, 10, 16, 16, 0, 0, 0, time.UTC)
	newHandlers := func(clock *time.Time) *Handlers {
		h := newTestHandlers(store, cache, slog.New(slog.DiscardHandler))
		h.SetNow(func() time.Time { return *clock })
		h.SetLifetime(life)
		return h
	}
	h := newHandlers(&now)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	targetA := "restart-a-" + suffix
	targetB := "restart-b-" + suffix
	caller := "restart-caller-" + suffix
	const fromAddr = "203.0.113.40:40"
	t.Cleanup(func() {
		_ = cache.client.Del(ctx, "pending:"+targetA, "pending:"+targetB).Err()
	})

	for _, key := range []string{targetA, targetB, caller} {
		rec := postMux(mux, "/peers", peerJSON(key, "203.0.113.20:20", "available"))
		if rec.Code != http.StatusOK {
			t.Fatalf("register %s %d %s", key, rec.Code, rec.Body.String())
		}
	}
	idA := mustConnect(t, mux, caller, targetA, fromAddr)
	idB := mustConnect(t, mux, caller, targetB, fromAddr)
	t.Cleanup(func() {
		_ = cache.client.Del(ctx, "req:"+idA, "req:"+idB).Err()
	})

	raw, err := cache.client.Get(ctx, "req:"+idA).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "expires_at") || strings.Contains(string(raw), fromAddr) {
		t.Fatal("sealed request exposed plaintext")
	}
	plain, err := openRequest(redisEncKey(), raw)
	if err != nil || !strings.Contains(plain, "expires_at") || !strings.Contains(plain, fromAddr) {
		t.Fatalf("opened body %q %v", plain, err)
	}

	h2 := newHandlers(&now)
	if err := h2.LoadRequests(ctx); err != nil {
		t.Fatal(err)
	}
	mux2 := http.NewServeMux()
	registerTestHandlers(h2, mux2)

	rec := getReq(mux2, "/pending?key="+targetA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("pending %d %s", rec.Code, rec.Body.String())
	}
	body := strings.TrimRight(rec.Body.String(), "\n")
	for _, want := range []string{
		`"request_id":"` + idA + `"`,
		`"from_key":"` + testPeerKey(caller) + `"`,
		`"from_address":"` + fromAddr + `"`,
		`"to_key":"` + testPeerKey(targetA) + `"`,
		`"status":"pending"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("pending body %s missing %s", body, want)
		}
	}
	if strings.Contains(body, idB) {
		t.Fatalf("pending list included the other target: %s", body)
	}
	rec = getReq(mux2, "/requests/"+idA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	statusBody := strings.TrimRight(rec.Body.String(), "\n")
	for _, want := range []string{
		`"request_id":"` + idA + `"`,
		`"from_key":"` + testPeerKey(caller) + `"`,
		`"from_address":"` + fromAddr + `"`,
		`"to_key":"` + testPeerKey(targetA) + `"`,
		`"status":"pending"`,
	} {
		if !strings.Contains(statusBody, want) {
			t.Fatalf("status body %s missing %s", statusBody, want)
		}
	}
	if strings.Contains(statusBody, "expires_at") {
		t.Fatalf("status body contains expires_at: %s", statusBody)
	}

	rec = postMux(mux2, "/requests/"+idA+"/accept", "")
	requireAccepted(t, rec)

	h3now := now
	h3 := newHandlers(&h3now)
	if err := h3.LoadRequests(ctx); err != nil {
		t.Fatal(err)
	}
	mux3 := http.NewServeMux()
	registerTestHandlers(h3, mux3)
	rec = getReq(mux3, "/requests/"+idA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("restored decision %d %s", rec.Code, rec.Body.String())
	}
	decisionBody := strings.TrimRight(rec.Body.String(), "\n")
	if !strings.Contains(decisionBody, `"status":"accepted"`) || strings.Contains(decisionBody, "expires_at") {
		t.Fatalf("decision body %s", decisionBody)
	}
	pendingAfter := strings.TrimRight(getReq(mux3, "/pending?key="+targetA, "").Body.String(), "\n")
	if strings.Contains(pendingAfter, idA) {
		t.Fatalf("accepted id returned on the pending list: %s", pendingAfter)
	}

	h3.mu.RLock()
	deadline := h3.byID[idA].expiresAt
	h3.mu.RUnlock()
	h3now = deadline.Add(time.Nanosecond)
	rec = getReq(mux3, "/requests/"+idA, "")
	requirePhrase(t, rec, http.StatusNotFound, "request not found")
	n, err := cache.client.Exists(ctx, "req:"+idA).Result()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("req key survived the deadline")
	}
	ids, err := cache.PendingIDs(ctx, targetA)
	if err != nil {
		t.Fatal(err)
	}
	if containsID(ids, idA) {
		t.Fatalf("pending set still has %s: %#v", idA, ids)
	}

	h4now := h3now
	h4 := newHandlers(&h4now)
	if err := h4.LoadRequests(ctx); err != nil {
		t.Fatal(err)
	}
	mux4 := http.NewServeMux()
	registerTestHandlers(h4, mux4)
	rec = getReq(mux4, "/requests/"+idA, "")
	requirePhrase(t, rec, http.StatusNotFound, "request not found")
	rec = getReq(mux4, "/pending?key="+targetA, "")
	requirePhrase(t, rec, http.StatusOK, "[]")
}

func TestSealedRequestHidesAddress(t *testing.T) {
	addr := os.Getenv("SURFACE_TEST_REDIS")
	if addr == "" {
		t.Skip("SURFACE_TEST_REDIS unset")
	}
	cache := NewRedis(addr, "", redisEncKey())
	ctx := context.Background()
	if err := cache.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cache.Close(); err != nil {
			t.Error(err)
		}
	})

	store := testStore(t)
	h := newTestHandlers(store, cache, slog.New(slog.DiscardHandler))
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	caller := "sealed-caller-" + suffix
	target := "sealed-target-" + suffix
	const fromAddr = "203.0.113.44:4400"
	t.Cleanup(func() {
		_ = cache.client.Del(ctx, "pending:"+target).Err()
	})
	for _, key := range []string{caller, target} {
		rec := postMux(mux, "/peers", peerJSON(key, "203.0.113.45:45", "available"))
		if rec.Code != http.StatusOK {
			t.Fatalf("register %s %d %s", key, rec.Code, rec.Body.String())
		}
	}
	id := mustConnect(t, mux, caller, target, fromAddr)
	t.Cleanup(func() { _ = cache.client.Del(ctx, "req:"+id).Err() })

	raw, err := cache.client.Get(ctx, "req:"+id).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "from_address") || strings.Contains(string(raw), fromAddr) {
		t.Fatal("raw request contains the address")
	}
	plain, err := openRequest(redisEncKey(), raw)
	if err != nil || !strings.Contains(plain, fromAddr) || !strings.Contains(plain, "expires_at") {
		t.Fatalf("opened %q %v", plain, err)
	}
}

func containsID(ids []string, id string) bool {
	for _, item := range ids {
		if item == id {
			return true
		}
	}
	return false
}

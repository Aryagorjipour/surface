package connector

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestValidateBounds(t *testing.T) {
	cfg := DefaultConfig()
	longKey := strings.Repeat("k", 129)
	maxKey := strings.Repeat("k", 128)
	longAddr := strings.Repeat("a", 257)
	maxAddr := strings.Repeat("a", 256)
	runeKey := strings.Repeat("é", 128)
	runeKeyLong := strings.Repeat("é", 129)

	okKey := testPeerKey("limit-ok")
	f, ok := ValidateRegister(cfg, longKey, maxAddr, "available", longKey)
	if ok || f.Status != http.StatusBadRequest || f.Phrase != "key too long" {
		t.Fatalf("long key: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateRegister(cfg, maxKey, longAddr, "nope", maxKey)
	if ok || f.Phrase != "address too long" {
		t.Fatalf("long address before state: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateRegister(cfg, maxKey, maxAddr, "Available", maxKey)
	if ok || f.Phrase != "invalid state" {
		t.Fatalf("presence: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateRegister(cfg, "", maxAddr, "available", "")
	if ok || f.Phrase != "key, address, state required" {
		t.Fatalf("empty key: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateRegister(cfg, "  a", " z ", "available", "  a")
	if ok || f.Phrase != "invalid address" {
		t.Fatalf("untrimmed address: ok=%v fault=%+v", ok, f)
	}
	ceilingAddr := strings.Repeat("a", 254) + ":1"
	if len(ceilingAddr) != cfg.MaxAddressChars {
		t.Fatalf("ceiling address length %d", len(ceilingAddr))
	}
	if _, ok = ValidateRegister(cfg, okKey, ceilingAddr, "available", okKey); !ok {
		t.Fatal("exact ceilings refused")
	}
	f, ok = ValidateRegister(cfg, runeKey, "127.0.0.1:1", "busy", runeKey)
	if ok || f.Phrase != "invalid key" {
		t.Fatalf("128 code points: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateRegister(cfg, runeKeyLong, "127.0.0.1:1", "offline", runeKeyLong)
	if ok || f.Phrase != "key too long" {
		t.Fatalf("129 code points: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateRegister(cfg, okKey, "127.0.0.1:1", "available", "other")
	if ok || f.Phrase != "identity mismatch" {
		t.Fatalf("identity: ok=%v fault=%+v", ok, f)
	}

	f, ok = ValidateConnect(cfg, longKey, longKey, longAddr)
	if ok || f.Phrase != "key too long" {
		t.Fatalf("from_key first: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateConnect(cfg, "from", longKey, longAddr)
	if ok || f.Phrase != "key too long" {
		t.Fatalf("to_key next: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateConnect(cfg, "from", "to", longAddr)
	if ok || f.Phrase != "address too long" {
		t.Fatalf("address last: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateConnect(cfg, "", "to", "addr")
	if ok || f.Phrase != "from_key, to_key, from_address required" {
		t.Fatalf("missing connect: ok=%v fault=%+v", ok, f)
	}
	fromKey, toKey := testPeerKey("limit-from"), testPeerKey("limit-to")
	for _, addr := range []string{"[::1]:9001", "127.0.0.1:1"} {
		if _, ok = ValidateRegister(cfg, okKey, addr, "available", okKey); !ok {
			t.Fatalf("register %s refused", addr)
		}
		if _, ok = ValidateConnect(cfg, fromKey, toKey, addr); !ok {
			t.Fatalf("connect %s refused", addr)
		}
	}
	f, ok = ValidateRegister(cfg, okKey, "::1:9001", "available", okKey)
	if ok || f.Phrase != "invalid address" {
		t.Fatalf("register bare ipv6: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateConnect(cfg, fromKey, toKey, "::1:9001")
	if ok || f.Phrase != "invalid address" {
		t.Fatalf("connect bare ipv6: ok=%v fault=%+v", ok, f)
	}

	if _, ok = ValidateKey(cfg, okKey); !ok {
		t.Fatal("public key refused")
	}
	f, ok = ValidateKey(cfg, maxKey)
	if ok || f.Phrase != "invalid key" {
		t.Fatalf("name key: ok=%v fault=%+v", ok, f)
	}
	f, ok = ValidateKey(cfg, longKey)
	if ok || f.Phrase != "key too long" {
		t.Fatalf("key ceiling: ok=%v fault=%+v", ok, f)
	}
	if _, ok = ValidateID(cfg, strings.Repeat("i", 64)); !ok {
		t.Fatal("64 id refused")
	}
	f, ok = ValidateID(cfg, strings.Repeat("i", 65))
	if ok || f.Phrase != "identifier too long" {
		t.Fatalf("id ceiling: ok=%v fault=%+v", ok, f)
	}
}

func TestSourceWindow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SourceAllowance = 2
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	if SourceHost("192.0.2.1:1234") != "192.0.2.1" {
		t.Fatalf("ipv4 host: %s", SourceHost("192.0.2.1:1234"))
	}
	if SourceHost("[::1]:8080") != "::/64" {
		t.Fatalf("ipv6 host: %s", SourceHost("[::1]:8080"))
	}
	if SourceHost("") != "unknown" {
		t.Fatalf("empty host: %q", SourceHost(""))
	}
	if SourceHost("192.0.2.1:1234") != SourceHost("[::ffff:192.0.2.1]:9") {
		t.Fatal("ipv4-mapped address did not share the ipv4 bucket")
	}

	if !lim.AllowSource("198.51.100.1") {
		t.Fatal("first source request refused")
	}
	if !lim.AllowSource("198.51.100.1") {
		t.Fatal("second source request refused")
	}
	if lim.AllowSource("198.51.100.1") {
		t.Fatal("third source request allowed")
	}
	if !lim.AllowSource("198.51.100.2") {
		t.Fatal("other source refused")
	}

	now = now.Add(60 * time.Second)
	if lim.AllowSource("198.51.100.1") {
		t.Fatal("time exactly 60s later still inside the window")
	}
	now = now.Add(time.Nanosecond)
	if !lim.AllowSource("198.51.100.1") {
		t.Fatal("after the window the source is not allowed again")
	}
	if !lim.AllowSource("198.51.100.1") {
		t.Fatal("second request after the window was refused")
	}
	unknown := NewLimits(cfg)
	unknown.SetNow(func() time.Time { return now })
	if !unknown.AllowSource("") || !unknown.AllowSource("unknown") {
		t.Fatal("empty address did not share the unknown source")
	}
	if unknown.AllowSource("") {
		t.Fatal("shared unknown source exceeded without refusal")
	}
}

func TestParseLimitConfig(t *testing.T) {
	cfg, err := ParseLimitConfig(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	def := DefaultConfig()
	if cfg != def {
		t.Fatalf("unset: %+v", cfg)
	}
	cfg, err = ParseLimitConfig(func(k string) (string, bool) {
		if k == "SURFACE_SOURCE_ALLOWANCE" {
			return "", true
		}
		return "", false
	})
	if err != nil || cfg != def {
		t.Fatalf("empty value: %+v %v", cfg, err)
	}

	env := map[string]string{
		"SURFACE_SOURCE_ALLOWANCE":  "2",
		"SURFACE_KEY_ALLOWANCE":     "5",
		"SURFACE_MAX_KEY_CHARS":     "10",
		"SURFACE_MAX_ADDRESS_CHARS": "20",
		"SURFACE_MAX_ID_CHARS":      "8",
		"SURFACE_MAX_BODY_BYTES":    "100",
	}
	cfg, err = ParseLimitConfig(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SourceAllowance != 2 || cfg.KeyAllowance != 5 || cfg.MaxKeyChars != 10 ||
		cfg.MaxAddressChars != 20 || cfg.MaxIDChars != 8 || cfg.MaxBodyBytes != 100 {
		t.Fatalf("parsed: %+v", cfg)
	}

	cases := []struct {
		key    string
		val    string
		reason string
	}{
		{"SURFACE_SOURCE_ALLOWANCE", "0", "not a positive integer"},
		{"SURFACE_KEY_ALLOWANCE", "-3", "not a positive integer"},
		{"SURFACE_MAX_KEY_CHARS", "nope", "not a positive integer"},
		{"SURFACE_MAX_KEY_CHARS", "129", "above default"},
		{"SURFACE_MAX_ADDRESS_CHARS", "257", "above default"},
		{"SURFACE_MAX_ID_CHARS", "65", "above default"},
		{"SURFACE_MAX_BODY_BYTES", "8193", "above default"},
	}
	for _, tc := range cases {
		_, err = ParseLimitConfig(func(k string) (string, bool) {
			if k == tc.key {
				return tc.val, true
			}
			return "", false
		})
		if err == nil {
			t.Fatalf("%s=%s accepted", tc.key, tc.val)
		}
		msg := err.Error()
		if !strings.Contains(msg, tc.key) || !strings.Contains(msg, tc.reason) || strings.Contains(msg, tc.val) {
			t.Fatalf("%s=%s error %q", tc.key, tc.val, msg)
		}
	}
}

func TestKeyWindow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.KeyAllowance = 2
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	one := DefaultConfig()
	one.KeyAllowance = 1
	lim = NewLimits(one)
	lim.SetNow(func() time.Time { return now })
	alice, bob, carol, same := testPeerKey("alice"), testPeerKey("bob"), testPeerKey("carol"), testPeerKey("same")
	if !lim.AllowKey(alice, bob) {
		t.Fatal("first connect of two keys was refused")
	}
	if lim.AllowKey(alice, carol) {
		t.Fatal("exhausted key was allowed")
	}
	if !lim.AllowKey(carol) {
		t.Fatal("a key named on a refused request was charged")
	}
	if !lim.AllowKey(same, same) {
		t.Fatal("one request charged the same key twice")
	}
	if lim.AllowKey(same) {
		t.Fatal("same key ignored the single charge")
	}
	now = now.Add(60 * time.Second)
	if lim.AllowKey(same) {
		t.Fatal("key time exactly 60s later still counts")
	}
	now = now.Add(time.Nanosecond)
	if !lim.AllowKey(same) {
		t.Fatal("key window did not drop a time older than 60s")
	}

	bad := NewLimits(one)
	bad.SetNow(func() time.Time { return now })
	long := strings.Repeat("k", 129)
	for range 3 {
		if !bad.AllowKey(long) {
			t.Fatal("oversized key became a rate-limit identity")
		}
	}
}

func TestLimiterDropsIdleEntriesAfterWindow(t *testing.T) {
	cfg := DefaultConfig()
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	for i := 0; i < 32; i++ {
		host := "198.51.100." + strconv.Itoa(i+1)
		if !lim.AllowSource(host) {
			t.Fatalf("source %s refused", host)
		}
		if !lim.AllowKey(testPeerKey("idle-" + strconv.Itoa(i))) {
			t.Fatalf("key %d refused", i)
		}
	}
	lim.mu.Lock()
	sources, keys := len(lim.sources), len(lim.keys)
	lim.mu.Unlock()
	if sources != 32 || keys != 32 {
		t.Fatalf("filled sources %d keys %d", sources, keys)
	}

	now = now.Add(window + time.Nanosecond)
	if !lim.AllowSource("203.0.113.1") {
		t.Fatal("fresh source refused after idle window")
	}
	if !lim.AllowKey(testPeerKey("fresh")) {
		t.Fatal("fresh key refused after idle window")
	}
	lim.mu.Lock()
	sources, keys = len(lim.sources), len(lim.keys)
	_, keptOld := lim.sources["198.51.100.1"]
	lim.mu.Unlock()
	if sources != 1 || keys != 1 {
		t.Fatalf("idle entries remained sources %d keys %d", sources, keys)
	}
	if keptOld {
		t.Fatal("idle source stamp survived the window")
	}
}

func TestLimiterMapCapEvictsOldest(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SourceAllowance = 2
	cfg.KeyAllowance = 2
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	for i := 0; i < maxLimitEntries; i++ {
		host := "cap-src-" + strconv.Itoa(i)
		if !lim.AllowSource(host) {
			t.Fatalf("source %d refused before the cap", i)
		}
		if !lim.AllowKey(testPeerKey("cap-key-" + strconv.Itoa(i))) {
			t.Fatalf("key %d refused before the cap", i)
		}
		now = now.Add(time.Millisecond)
	}
	lim.mu.Lock()
	sources, keys := len(lim.sources), len(lim.keys)
	lim.mu.Unlock()
	if sources != maxLimitEntries || keys != maxLimitEntries {
		t.Fatalf("cap fill sources %d keys %d", sources, keys)
	}

	if !lim.AllowSource("cap-src-new") {
		t.Fatal("source past the map cap was refused")
	}
	if !lim.AllowKey(testPeerKey("cap-key-new")) {
		t.Fatal("key past the map cap was refused")
	}
	if !lim.AllowSource("cap-src-1") {
		t.Fatal("existing source under allowance was refused at the cap")
	}
	if !lim.AllowKey(testPeerKey("cap-key-1")) {
		t.Fatal("existing key under allowance was refused at the cap")
	}
	lim.mu.Lock()
	sources, keys = len(lim.sources), len(lim.keys)
	_, keptOldestSrc := lim.sources["cap-src-0"]
	_, keptOldestKey := lim.keys[testPeerKey("cap-key-0")]
	_, keptNewSrc := lim.sources["cap-src-new"]
	_, keptNewKey := lim.keys[testPeerKey("cap-key-new")]
	lim.mu.Unlock()
	if sources != maxLimitEntries || keys != maxLimitEntries {
		t.Fatalf("cap grew sources %d keys %d", sources, keys)
	}
	if keptOldestSrc || keptOldestKey {
		t.Fatal("oldest entry survived the cap eviction")
	}
	if !keptNewSrc || !keptNewKey {
		t.Fatal("new id was not stored after eviction")
	}

	now = now.Add(window + time.Nanosecond)
	if !lim.AllowSource("cap-src-later") {
		t.Fatal("source refused after idle entries expired")
	}
	if !lim.AllowKey(testPeerKey("cap-key-later")) {
		t.Fatal("key refused after idle entries expired")
	}
	lim.mu.Lock()
	sources, keys = len(lim.sources), len(lim.keys)
	lim.mu.Unlock()
	if sources != 1 || keys != 1 {
		t.Fatalf("after expiry sources %d keys %d", sources, keys)
	}
}

func TestIPv6SourcesShareSlash64Bucket(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SourceAllowance = 2
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	sameA := SourceHost("[2001:db8:1:2::1]:443")
	sameB := SourceHost("[2001:db8:1:2:ffff::9]:80")
	other := SourceHost("[2001:db8:1:3::1]:443")
	if sameA != sameB {
		t.Fatalf("same /64 buckets %q %q", sameA, sameB)
	}
	if sameA == other {
		t.Fatalf("different /64 shared bucket %q", sameA)
	}
	if !lim.AllowSource(sameA) || !lim.AllowSource(sameB) {
		t.Fatal("first two requests in one /64 were refused")
	}
	if lim.AllowSource(SourceHost("[2001:db8:1:2::abcd]:9")) {
		t.Fatal("third request in the same /64 was allowed")
	}
	if !lim.AllowSource(other) {
		t.Fatal("other /64 was refused")
	}

	mapped := NewLimits(cfg)
	mapped.SetNow(func() time.Time { return now })
	if !mapped.AllowSource(SourceHost("192.0.2.8:1")) || !mapped.AllowSource(SourceHost("[::ffff:192.0.2.8]:2")) {
		t.Fatal("ipv4-mapped source did not share the ipv4 allowance")
	}
	if mapped.AllowSource("192.0.2.8") {
		t.Fatal("ipv4-mapped source ignored the shared allowance")
	}
}

func testSlash64(i int) string {
	return SourceHost("[2001:db8:" + strconv.FormatInt(int64(i), 16) + "::1]:1")
}

func TestSourceMapDoesNotEvictThrottledID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SourceAllowance = 5
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	victim := SourceHost("[::1]:1")
	for i := 0; i < cfg.SourceAllowance; i++ {
		if !lim.AllowSource(victim) {
			t.Fatalf("victim request %d refused", i)
		}
	}
	if lim.AllowSource(victim) {
		t.Fatal("victim was not throttled")
	}

	now = now.Add(time.Millisecond)
	for i := 0; i < maxLimitEntries; i++ {
		if !lim.AllowSource(testSlash64(i + 1)) {
			t.Fatalf("other /64 %d refused", i)
		}
		now = now.Add(time.Millisecond)
	}
	if lim.AllowSource(victim) {
		t.Fatal("throttled victim was admitted after cap-many other ids")
	}
	lim.mu.Lock()
	_, kept := lim.sources[victim]
	n := len(lim.sources)
	lim.mu.Unlock()
	if !kept {
		t.Fatal("throttled victim was evicted")
	}
	if n != maxLimitEntries {
		t.Fatalf("source map size %d", n)
	}
}

func TestSourceMapFullEvictableAdmitsNewID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SourceAllowance = 5
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	for i := 0; i < maxLimitEntries; i++ {
		if !lim.AllowSource(testSlash64(i + 1)) {
			t.Fatalf("source %d refused before the cap", i)
		}
		now = now.Add(time.Millisecond)
	}
	if !lim.AllowSource(testSlash64(maxLimitEntries + 1)) {
		t.Fatal("new source refused when the map had evictable entries")
	}
	lim.mu.Lock()
	n := len(lim.sources)
	_, keptOldest := lim.sources[testSlash64(1)]
	_, keptNew := lim.sources[testSlash64(maxLimitEntries+1)]
	lim.mu.Unlock()
	if n != maxLimitEntries {
		t.Fatalf("source map grew to %d", n)
	}
	if keptOldest {
		t.Fatal("oldest evictable source survived the cap")
	}
	if !keptNew {
		t.Fatal("new source was not stored")
	}
}

func TestSourceMapFullThrottledRefusesUntilWindow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SourceAllowance = 1
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	for i := 0; i < maxLimitEntries; i++ {
		if !lim.AllowSource(testSlash64(i + 1)) {
			t.Fatalf("source %d refused before the cap", i)
		}
	}
	if lim.AllowSource(testSlash64(maxLimitEntries + 1)) {
		t.Fatal("new source admitted while every entry was throttled")
	}
	lim.mu.Lock()
	n := len(lim.sources)
	_, stored := lim.sources[testSlash64(maxLimitEntries+1)]
	lim.mu.Unlock()
	if n != maxLimitEntries {
		t.Fatalf("refused source changed map size to %d", n)
	}
	if stored {
		t.Fatal("refused source occupied a slot")
	}

	now = now.Add(window)
	if lim.AllowSource(testSlash64(maxLimitEntries + 1)) {
		t.Fatal("new source admitted while stamps were still inside the window")
	}
	now = now.Add(time.Nanosecond)
	if !lim.AllowSource(testSlash64(maxLimitEntries + 1)) {
		t.Fatal("new source refused after the window ended")
	}
}

func TestKeyMapDoesNotEvictThrottledID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.KeyAllowance = 5
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	victim := testPeerKey("evict-victim")
	for i := 0; i < cfg.KeyAllowance; i++ {
		if !lim.AllowKey(victim) {
			t.Fatalf("victim request %d refused", i)
		}
	}
	if lim.AllowKey(victim) {
		t.Fatal("victim was not throttled")
	}

	now = now.Add(time.Millisecond)
	for i := 0; i < maxLimitEntries; i++ {
		if !lim.AllowKey(testPeerKey("evict-other-" + strconv.Itoa(i))) {
			t.Fatalf("other key %d refused", i)
		}
		now = now.Add(time.Millisecond)
	}
	if lim.AllowKey(victim) {
		t.Fatal("throttled victim was admitted after cap-many other ids")
	}
	lim.mu.Lock()
	_, kept := lim.keys[victim]
	n := len(lim.keys)
	lim.mu.Unlock()
	if !kept {
		t.Fatal("throttled victim was evicted")
	}
	if n != maxLimitEntries {
		t.Fatalf("key map size %d", n)
	}
}

func TestKeyMapFullEvictableAdmitsNewID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.KeyAllowance = 5
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	for i := 0; i < maxLimitEntries; i++ {
		if !lim.AllowKey(testPeerKey("evict-fill-" + strconv.Itoa(i))) {
			t.Fatalf("key %d refused before the cap", i)
		}
		now = now.Add(time.Millisecond)
	}
	fresh := testPeerKey("evict-fill-new")
	if !lim.AllowKey(fresh) {
		t.Fatal("new key refused when the map had evictable entries")
	}
	lim.mu.Lock()
	n := len(lim.keys)
	_, keptOldest := lim.keys[testPeerKey("evict-fill-0")]
	_, keptNew := lim.keys[fresh]
	lim.mu.Unlock()
	if n != maxLimitEntries {
		t.Fatalf("key map grew to %d", n)
	}
	if keptOldest {
		t.Fatal("oldest evictable key survived the cap")
	}
	if !keptNew {
		t.Fatal("new key was not stored")
	}
}

func TestKeyMapFullThrottledRefusesUntilWindow(t *testing.T) {
	cfg := DefaultConfig()
	cfg.KeyAllowance = 1
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	for i := 0; i < maxLimitEntries; i++ {
		if !lim.AllowKey(testPeerKey("evict-full-" + strconv.Itoa(i))) {
			t.Fatalf("key %d refused before the cap", i)
		}
	}
	fresh := testPeerKey("evict-full-new")
	if lim.AllowKey(fresh) {
		t.Fatal("new key admitted while every entry was throttled")
	}
	lim.mu.Lock()
	n := len(lim.keys)
	_, stored := lim.keys[fresh]
	lim.mu.Unlock()
	if n != maxLimitEntries {
		t.Fatalf("refused key changed map size to %d", n)
	}
	if stored {
		t.Fatal("refused key occupied a slot")
	}

	now = now.Add(window)
	if lim.AllowKey(fresh) {
		t.Fatal("new key admitted while stamps were still inside the window")
	}
	now = now.Add(time.Nanosecond)
	if !lim.AllowKey(fresh) {
		t.Fatal("new key refused after the window ended")
	}
}

func TestEvictedUnderAllowanceIDGetsOneFreshCounter(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SourceAllowance = 3
	cfg.KeyAllowance = 3
	lim := NewLimits(cfg)
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	lim.SetNow(func() time.Time { return now })

	srcVictim := SourceHost("[::1]:1")
	keyVictim := testPeerKey("fresh-victim")
	for i := 0; i < cfg.SourceAllowance; i++ {
		if !lim.AllowSource(srcVictim) {
			t.Fatalf("source victim request %d refused", i)
		}
		if !lim.AllowKey(keyVictim) {
			t.Fatalf("key victim request %d refused", i)
		}
	}
	if lim.AllowSource(srcVictim) {
		t.Fatal("source victim was not throttled")
	}
	if lim.AllowKey(keyVictim) {
		t.Fatal("key victim was not throttled")
	}

	now = now.Add(time.Millisecond)
	underSrc := testSlash64(1)
	underKey := testPeerKey("fresh-under-0")
	if !lim.AllowSource(underSrc) {
		t.Fatal("under-allowance source refused")
	}
	if !lim.AllowKey(underKey) {
		t.Fatal("under-allowance key refused")
	}
	now = now.Add(time.Millisecond)
	for i := 2; i < maxLimitEntries; i++ {
		if !lim.AllowSource(testSlash64(i)) {
			t.Fatalf("fill source %d refused", i)
		}
		if !lim.AllowKey(testPeerKey("fresh-under-" + strconv.Itoa(i-1))) {
			t.Fatalf("fill key %d refused", i)
		}
		now = now.Add(time.Millisecond)
	}
	lim.mu.Lock()
	sources, keys := len(lim.sources), len(lim.keys)
	lim.mu.Unlock()
	if sources != maxLimitEntries || keys != maxLimitEntries {
		t.Fatalf("cap fill sources %d keys %d", sources, keys)
	}

	if !lim.AllowSource(testSlash64(maxLimitEntries + 1)) {
		t.Fatal("new source refused when under-allowance ids could be evicted")
	}
	if !lim.AllowKey(testPeerKey("fresh-under-new")) {
		t.Fatal("new key refused when under-allowance ids could be evicted")
	}

	if lim.AllowSource(srcVictim) {
		t.Fatal("throttled source was refreshed")
	}
	if lim.AllowKey(keyVictim) {
		t.Fatal("throttled key was refreshed")
	}
	lim.mu.Lock()
	_, keptSrcVictim := lim.sources[srcVictim]
	_, keptKeyVictim := lim.keys[keyVictim]
	_, keptUnderSrc := lim.sources[underSrc]
	_, keptUnderKey := lim.keys[underKey]
	lim.mu.Unlock()
	if !keptSrcVictim {
		t.Fatal("throttled source was evicted")
	}
	if !keptKeyVictim {
		t.Fatal("throttled key was evicted")
	}
	if keptUnderSrc {
		t.Fatal("oldest under-allowance source survived the eviction")
	}
	if keptUnderKey {
		t.Fatal("oldest under-allowance key survived the eviction")
	}

	for i := 0; i < cfg.SourceAllowance; i++ {
		if !lim.AllowSource(underSrc) {
			t.Fatalf("evicted source fresh allowance request %d refused", i)
		}
	}
	if lim.AllowSource(underSrc) {
		t.Fatal("evicted source received more than one fresh allowance")
	}
	for i := 0; i < cfg.KeyAllowance; i++ {
		if !lim.AllowKey(underKey) {
			t.Fatalf("evicted key fresh allowance request %d refused", i)
		}
	}
	if lim.AllowKey(underKey) {
		t.Fatal("evicted key received more than one fresh allowance")
	}
	if lim.AllowSource(srcVictim) {
		t.Fatal("throttled source was refreshed after the evicted id returned")
	}
	if lim.AllowKey(keyVictim) {
		t.Fatal("throttled key was refreshed after the evicted id returned")
	}
}

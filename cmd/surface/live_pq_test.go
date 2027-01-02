package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Aryagorjipour/surface/pkg/session"
)

func TestLivePQOnlyFlagAndEnv(t *testing.T) {
	def, err := parseSurface([]string{"http://connector.example:8080", "alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if def.livePQOnly {
		t.Fatal("default live PQ-only is on")
	}
	flagged, err := parseSurface([]string{"--live-pq-only", "http://connector.example:8080", "alice"}, nil)
	if err != nil || !flagged.livePQOnly {
		t.Fatalf("flag %+v %v", flagged, err)
	}
	for _, raw := range []string{"1", "true", "t"} {
		got, err := parseSurface([]string{"http://connector.example:8080", "alice"}, func(k string) (string, bool) {
			if k == "SURFACE_LIVE_PQ_ONLY" {
				return raw, true
			}
			if k == "SURFACE_ALLOW_CLASSIC_FALLBACK" {
				return "1", true
			}
			return "", false
		})
		if err != nil || !got.livePQOnly {
			t.Fatalf("env %q %+v %v", raw, got, err)
		}
	}
	classic, err := classicFallbackEnabled(func(k string) (string, bool) {
		if k == "SURFACE_ALLOW_CLASSIC_FALLBACK" {
			return "1", true
		}
		if k == "SURFACE_LIVE_PQ_ONLY" {
			return "1", true
		}
		return "", false
	})
	if err != nil || !classic {
		t.Fatalf("classic fallback independent %v %v", classic, err)
	}
}

func TestKnownV3PinRoundTripAndLegacyFile(t *testing.T) {
	a := testPinApp(t)
	key := testPublic(t)
	if err := a.bindLabel("bob", key); err != nil {
		t.Fatal(err)
	}
	a.recordPeerV3(key)
	if !a.peerKnownV3(key) {
		t.Fatal("known-v3 was not recorded")
	}
	path, err := pinsPath(a.pinsRoot, a.myKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc pinDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != pinsVersion {
		t.Fatalf("version %d", doc.Version)
	}
	if len(doc.KnownV3) != 1 || doc.KnownV3[0] != key {
		t.Fatalf("known_v3 %+v", doc.KnownV3)
	}

	reloaded := testPinApp(t)
	reloaded.pinsRoot = a.pinsRoot
	reloaded.myKey = a.myKey
	if err := reloaded.loadPins(); err != nil {
		t.Fatal(err)
	}
	if !reloaded.peerKnownV3(key) {
		t.Fatal("known-v3 did not survive reload")
	}

	legacy := testPinApp(t)
	legacyPath, err := pinsPath(legacy.pinsRoot, legacy.myKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(legacyPath[:len(legacyPath)-len("/pins.json")], 0o700); err != nil {
		t.Fatal(err)
	}
	oldKey := testPublic(t)
	legacyDoc := []byte(`{"version":1,"keys":["` + oldKey + `"],"labels":{}}` + "\n")
	if err := os.WriteFile(legacyPath, legacyDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := legacy.loadPins(); err != nil {
		t.Fatal(err)
	}
	if legacy.peerKnownV3(oldKey) {
		t.Fatal("legacy pin file invented a known-v3 record")
	}
	if !session.ValidPublic(oldKey) {
		t.Fatal("legacy key")
	}
}

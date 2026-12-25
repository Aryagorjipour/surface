package main

import (
	"encoding/json"
	"testing"
)

func TestSameDisplayLabelRegistersDistinctPublicKeys(t *testing.T) {
	base, _ := startPathConnector(t)
	t.Chdir(t.TempDir())
	first := startPathSurface(t, base, "dev", "alice", "", "", "127.0.0.1:0")
	t.Chdir(t.TempDir())
	second := startPathSurface(t, base, "dev", "alice", "", "", "127.0.0.1:0")
	if first.app.myKey != "alice" || second.app.myKey != "alice" {
		t.Fatal("labels changed")
	}
	if first.app.peerKey() == "" || first.app.peerKey() == second.app.peerKey() {
		t.Fatalf("keys %s %s", first.app.peerKey(), second.app.peerKey())
	}
	for _, key := range []string{first.app.peerKey(), second.app.peerKey()} {
		body := getPath(t, base, "dev", "/peers/"+key)
		var peer struct {
			Key      string `json:"key"`
			Identity string `json:"identity"`
		}
		if err := json.Unmarshal(body, &peer); err != nil {
			t.Fatal(err)
		}
		if peer.Key != key || peer.Identity != key {
			t.Fatalf("peer %+v want %s", peer, key)
		}
	}
}

package main

import (
	"strings"
	"testing"
)

func TestCollectRefusedUnauthOncePerDrop(t *testing.T) {
	base, dbPath := startMailboxConnectorDB(t)
	root := t.TempDir()
	t.Chdir(root)

	alice := testMailboxApp(t, "alice", base, root)
	bob := testMailboxApp(t, "bob", base, root)
	bindAndHold(t, alice, bob)
	if err := bob.publishLocalPreKeys(); err != nil {
		t.Fatal(err)
	}
	if err := alice.startOffline("bob", "keep-this-drop"); err != nil {
		t.Fatal(err)
	}

	id, body := onlyMailboxRow(t, dbPath)
	body[len(body)-1] ^= 0xff
	rewriteMailboxBody(t, dbPath, id, body)

	first := captureStdout(t, bob.collect)
	if strings.Count(first, "collect refused") != 1 || !strings.Contains(first, "unauth") {
		t.Fatalf("first collect %q", first)
	}
	second := captureStdout(t, bob.collect)
	if strings.Contains(second, "collect refused") {
		t.Fatalf("repeated collect printed again %q", second)
	}
	if n := mailboxRowCount(t, dbPath); n != 1 {
		t.Fatalf("unopenable drop deleted, rows %d", n)
	}
}

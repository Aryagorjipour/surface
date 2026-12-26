package connectorclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestChannelRoutes(t *testing.T) {
	auth := newPOPServer("")
	var sawPutKP, sawCreate, sawHandshake, sawMessage bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/auth/") {
			auth.ServeHTTP(w, r)
			return
		}
		token := r.Header.Get("X-Surface-Session")
		auth.mu.Lock()
		_, ok := auth.sessions[token]
		auth.mu.Unlock()
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/ds/key-packages":
			sawPutKP = true
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/ds/key-packages/peer":
			_, _ = w.Write([]byte(`{"blob":"YQ"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/ds/channels":
			sawCreate = true
			_, _ = w.Write([]byte(`{"id":"room","mode":"group","epoch":0,"owner":"me","members":[{"identity":"me","leaf":0}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/ds/channels/room":
			_, _ = w.Write([]byte(`{"id":"room","mode":"group","epoch":1,"owner":"me","members":[{"identity":"me","leaf":0}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/ds/channels/room/handshake":
			sawHandshake = true
			_, _ = w.Write([]byte(`{"ok":true,"epoch":1}`))
		case r.Method == http.MethodGet && r.URL.Path == "/ds/channels/room/handshake":
			_, _ = w.Write([]byte(`{"messages":[{"id":2,"kind":"commit","epoch":0,"sender":"me","blob":"YQ"}],"epoch":1}`))
		case r.Method == http.MethodPost && r.URL.Path == "/ds/channels/room/messages":
			sawMessage = true
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/ds/channels/room/messages":
			_, _ = w.Write([]byte(`{"messages":[{"id":3,"epoch":1,"sender":"me","blob":"YQ"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{BaseURL: srv.URL, Identity: testIdentity(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.PutKeyPackage(ctx, []byte("kp")); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetKeyPackage(ctx, "peer")
	if err != nil || string(got) != "a" {
		t.Fatalf("kp %q %v", got, err)
	}
	ch, err := c.CreateDSChannel(ctx, "room", "group", nil)
	if err != nil || ch.ID != "room" {
		t.Fatalf("create %+v %v", ch, err)
	}
	info, err := c.GetDSChannel(ctx, "room")
	if err != nil || info.Epoch != 1 {
		t.Fatalf("info %+v %v", info, err)
	}
	if err := c.PutHandshake(ctx, "room", []byte("commit"), ""); err != nil {
		t.Fatal(err)
	}
	hs, epoch, err := c.GetHandshake(ctx, "room", 0)
	if err != nil || epoch != 1 || len(hs) != 1 || string(hs[0].Blob) != "a" {
		t.Fatalf("handshake %+v %d %v", hs, epoch, err)
	}
	if err := c.PutChannelMessage(ctx, "room", []byte("msg")); err != nil {
		t.Fatal(err)
	}
	msgs, err := c.GetChannelMessages(ctx, "room", 0)
	if err != nil || len(msgs) != 1 || msgs[0].ID != 3 {
		t.Fatalf("messages %+v %v", msgs, err)
	}
	if !sawPutKP || !sawCreate || !sawHandshake || !sawMessage {
		t.Fatal("missing route")
	}
}

package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Aryagorjipour/surface/internal/relay"
	"github.com/Aryagorjipour/surface/pkg/connectorclient"
	"github.com/pion/logging"
	"github.com/pion/turn/v5"
)

func TestRelayCredentialsUnconfiguredAndGated(t *testing.T) {
	store := testStore(t)
	h := NewHandlers(store, nil, slog.New(slog.DiscardHandler), nil)
	h.SetBearer(testBearer)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	token := mintTestSession(mux, testPeerKey("relay-user"))
	rec := callMuxSession(mux, http.MethodPost, "/relay/credentials", "", "", testBearer, token)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured %d %s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("relay credential issuance is not configured")) {
		t.Fatalf("body %s", rec.Body.String())
	}

	ents := relay.NewMemoryEntitlementStore()
	h.SetRelay(RelayIssuerConfig{
		Secret:       "connector-relay-secret",
		Realm:        "surface",
		URLs:         []string{"turn:127.0.0.1:3478"},
		Policy:       relay.PolicyPaidOnly,
		Entitlements: ents,
	})

	rec = callMuxSession(mux, http.MethodPost, "/relay/credentials", "", "", testBearer, token)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unentitled %d %s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(relay.ErrNotEntitled.Error())) {
		t.Fatalf("body %s", rec.Body.String())
	}

	pub := testPeerKey("relay-user")
	if err := ents.Grant(context.Background(), relay.Entitlement{
		PubKey: pub, Plan: relay.PlanPaid, Active: true, EntitlementID: "paid-user",
	}); err != nil {
		t.Fatal(err)
	}
	rec = callMuxSession(mux, http.MethodPost, "/relay/credentials", "", "", testBearer, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("entitled %d %s", rec.Code, rec.Body.String())
	}
	var issued relayCredentialResponse
	if err := json.NewDecoder(rec.Body).Decode(&issued); err != nil {
		t.Fatal(err)
	}
	if issued.Username == "" || issued.Password == "" || issued.Realm != "surface" || len(issued.URLs) != 1 {
		t.Fatalf("%+v", issued)
	}
	if _, _, err := relay.VerifyCredentials("connector-relay-secret", issued.Username, issued.Password, time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := ents.Revoke(context.Background(), pub); err != nil {
		t.Fatal(err)
	}
	rec = callMuxSession(mux, http.MethodPost, "/relay/credentials", "", "", testBearer, token)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("revoked issue %d %s", rec.Code, rec.Body.String())
	}
}

func TestRelayCredentialsEnterpriseAndOpenPolicy(t *testing.T) {
	store := testStore(t)
	h := NewHandlers(store, nil, slog.New(slog.DiscardHandler), nil)
	h.SetBearer(testBearer)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	ents := relay.NewMemoryEntitlementStore()
	h.SetRelay(RelayIssuerConfig{
		Secret:       "connector-relay-secret",
		URLs:         []string{"turn:127.0.0.1:3478"},
		Policy:       relay.PolicyPaidOnly,
		Entitlements: ents,
	})
	pub := testPeerKey("enterprise-user")
	if err := ents.Grant(context.Background(), relay.Entitlement{
		PubKey: pub, Plan: relay.PlanEnterprise, Active: true, EntitlementID: "ent-1",
	}); err != nil {
		t.Fatal(err)
	}
	token := mintTestSession(mux, pub)
	rec := callMuxSession(mux, http.MethodPost, "/relay/credentials", "", "", testBearer, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("enterprise %d %s", rec.Code, rec.Body.String())
	}

	h.SetRelay(RelayIssuerConfig{
		Secret:       "connector-relay-secret",
		URLs:         []string{"turn:127.0.0.1:3478"},
		Policy:       relay.PolicyOpen,
		Entitlements: ents,
	})
	openToken := mintTestSession(mux, testPeerKey("open-user"))
	rec = callMuxSession(mux, http.MethodPost, "/relay/credentials", "", "", testBearer, openToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("open %d %s", rec.Code, rec.Body.String())
	}
}

func TestIssuedCredentialsAllocateUntilRevoked(t *testing.T) {
	ents := relay.NewMemoryEntitlementStore()
	secret := "live-relay-secret"
	turnSrv, err := relay.Listen(relay.Config{
		ListenAddr:   "127.0.0.1:0",
		PublicIP:     net.ParseIP("127.0.0.1"),
		Realm:        "surface",
		SharedSecret: secret,
		Entitlements: ents,
		Policy:       relay.PolicyPaidOnly,
		Logger:       slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = turnSrv.Close() })

	h := NewHandlers(testStore(t), nil, slog.New(slog.DiscardHandler), nil)
	h.SetRelay(RelayIssuerConfig{
		Secret:       secret,
		Realm:        "surface",
		URLs:         []string{"turn:" + turnSrv.Addr().String()},
		Policy:       relay.PolicyPaidOnly,
		Entitlements: ents,
	})
	mux := http.NewServeMux()
	h.Register(mux)
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	id := testPeerPriv("live-relay-user")
	client, err := connectorclient.New(connectorclient.Config{
		BaseURL:    httpSrv.URL,
		Identity:   id,
		HTTPClient: httpSrv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.RelayCredentials(ctx); err != connectorclient.ErrRelayNotEntitled {
		t.Fatalf("unentitled client: %v", err)
	}

	pub := client.PublicKey()
	if err := ents.Grant(ctx, relay.Entitlement{PubKey: pub, Plan: relay.PlanPaid, Active: true, EntitlementID: "live"}); err != nil {
		t.Fatal(err)
	}
	creds, err := client.RelayCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tryAllocate(turnSrv.Addr().String(), creds.Username, creds.Password, creds.Realm); err != nil {
		t.Fatalf("allocate: %v", err)
	}

	if err := ents.Revoke(ctx, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RelayCredentials(ctx); err != connectorclient.ErrRelayNotEntitled {
		t.Fatalf("revoked issue: %v", err)
	}
	if err := tryAllocate(turnSrv.Addr().String(), creds.Username, creds.Password, creds.Realm); err == nil {
		t.Fatal("revoked identity allocated with previously issued credentials")
	}
}

func tryAllocate(server, username, password, realm string) error {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: server,
		TURNServerAddr: server,
		Conn:           conn,
		Username:       username,
		Password:       password,
		Realm:          realm,
		LoggerFactory:  logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Listen(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	relayConn, err := client.AllocateWithContext(ctx)
	if err != nil {
		return err
	}
	return relayConn.Close()
}

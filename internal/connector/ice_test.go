package connector

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"
)

func TestICESignalScopedToRequestParties(t *testing.T) {
	store := testStore(t)
	h := newTestHandlers(store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.SetBearer(testBearer)
	mux := http.NewServeMux()
	registerTestHandlers(h, mux)

	if rec := postPeer(t, mux, "ice-alice", "127.0.0.1:9001", "available"); rec.Code != http.StatusOK {
		t.Fatalf("alice %d %s", rec.Code, rec.Body.String())
	}
	if rec := postPeer(t, mux, "ice-bob", "127.0.0.1:9002", "available"); rec.Code != http.StatusOK {
		t.Fatalf("bob %d %s", rec.Code, rec.Body.String())
	}
	created := callMux(mux, http.MethodPost, "/connect", connectJSON("ice-alice", "ice-bob", "127.0.0.1:9001"), "")
	if created.Code != http.StatusCreated {
		t.Fatalf("connect %d %s", created.Code, created.Body.String())
	}
	var cr struct {
		ID string `json:"request_id"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &cr); err != nil || cr.ID == "" {
		t.Fatal(created.Body.String())
	}

	aliceTok := mintTestSession(mux, testPeerKey("ice-alice"))
	bobTok := mintTestSession(mux, testPeerKey("ice-bob"))
	carolTok := mintTestSession(mux, testPeerKey("ice-carol"))

	pending := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/ice", `{"ufrag":"abcd","pwd":"efghijkl"}`, "", testBearer, aliceTok)
	if pending.Code != http.StatusConflict {
		t.Fatalf("pending ice %d %s", pending.Code, pending.Body.String())
	}

	if rec := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/accept", "", "", testBearer, bobTok); rec.Code != http.StatusOK {
		t.Fatalf("accept %d %s", rec.Code, rec.Body.String())
	}

	carol := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/ice", `{"ufrag":"abcd","pwd":"efghijkl"}`, "", testBearer, carolTok)
	if carol.Code != http.StatusForbidden {
		t.Fatalf("carol ice %d %s", carol.Code, carol.Body.String())
	}

	posted := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/ice", `{"ufrag":"aliceufrag","pwd":"alicepwdvalue","candidates":["candidate:1 1 UDP 1 127.0.0.1 9 typ host"]}`, "", testBearer, aliceTok)
	if posted.Code != http.StatusOK {
		t.Fatalf("alice post %d %s", posted.Code, posted.Body.String())
	}
	got := callMuxSession(mux, http.MethodGet, "/requests/"+cr.ID+"/ice", "", "", testBearer, bobTok)
	if got.Code != http.StatusOK {
		t.Fatalf("bob get %d %s", got.Code, got.Body.String())
	}
	var signal ICESignal
	if err := json.Unmarshal(got.Body.Bytes(), &signal); err != nil {
		t.Fatal(err)
	}
	if signal.Ufrag != "aliceufrag" || signal.Pwd != "alicepwdvalue" || len(signal.Candidates) != 1 {
		t.Fatalf("signal %+v", signal)
	}

	empty := callMuxSession(mux, http.MethodGet, "/requests/"+cr.ID+"/ice", "", "", testBearer, aliceTok)
	if empty.Code != http.StatusOK {
		t.Fatalf("alice get %d %s", empty.Code, empty.Body.String())
	}
	var mine ICESignal
	if err := json.Unmarshal(empty.Body.Bytes(), &mine); err != nil {
		t.Fatal(err)
	}
	if mine.Ufrag != "" || len(mine.Candidates) != 0 {
		t.Fatalf("alice saw own signal %+v", mine)
	}

	pionForm := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/ice", `{"ufrag":"bobufrag","pwd":"bobpwdvalue","candidates":["1 1 UDP 1 127.0.0.1 10 typ host"]}`, "", testBearer, bobTok)
	if pionForm.Code != http.StatusOK {
		t.Fatalf("pion candidate %d %s", pionForm.Code, pionForm.Body.String())
	}
	bad := callMuxSession(mux, http.MethodPost, "/requests/"+cr.ID+"/ice", `{"ufrag":"x","pwd":"y","candidates":["nope"]}`, "", testBearer, bobTok)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad candidate %d %s", bad.Code, bad.Body.String())
	}
}

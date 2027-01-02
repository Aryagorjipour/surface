package connector

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"github.com/Aryagorjipour/surface/internal/mailbox"
	"github.com/Aryagorjipour/surface/pkg/mailboxclient"
)

// MountMailbox installs the drop routes when ttl is positive.
// A non-positive ttl drops the mailbox table and mounts nothing.
// The returned function waits until expiry has stopped. It is nil when ttl is not positive.
func (h *Handlers) MountMailbox(ctx context.Context, mux *http.ServeMux, ttl, every time.Duration) (func(), error) {
	if h == nil || mux == nil {
		return nil, mailboxclient.ErrInvalid
	}
	s, _ := h.presence.(*Store)
	if s == nil || s.db == nil {
		return nil, mailboxclient.ErrInvalid
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ttl <= 0 {
		if err := mailbox.Remove(ctx, s.db); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if err := mailbox.Migrate(ctx, s.db); err != nil {
		return nil, err
	}
	shelf, err := mailbox.NewShelf(s.db, ttl, func() time.Time { return h.clock() })
	if err != nil {
		return nil, err
	}
	h.routeUser(mux, "PUT /mailbox/{id}", "stage", h.stageDrop(shelf))
	h.routeUser(mux, "GET /mailbox/{slot}", "pull", h.pullSlot(shelf))
	h.routeUser(mux, "DELETE /mailbox/{id}", "delete", h.deleteDrop(shelf))
	return shelf.RunExpire(ctx, every), nil
}

func (h *Handlers) requireMailboxOwner(w http.ResponseWriter, r *http.Request, op string, slot mailboxclient.Slot) bool {
	_, mailboxKey, ok := h.sessionMailbox(w, r)
	if !ok {
		h.reject(w, http.StatusUnauthorized, op, "unauthorized")
		return false
	}
	if mailboxKey == "" {
		h.reject(w, http.StatusForbidden, op, "forbidden")
		return false
	}
	owner, err := mailboxclient.ParseRecipientKey(mailboxKey)
	if err != nil || mailboxclient.SlotOf(owner) != slot {
		h.reject(w, http.StatusForbidden, op, "forbidden")
		return false
	}
	if header := r.Header.Get(MailboxKeyHeader); header != "" {
		presented, err := mailboxclient.ParseRecipientKey(header)
		if err != nil || presented.String() != owner.String() {
			h.reject(w, http.StatusForbidden, op, "forbidden")
			return false
		}
	}
	return true
}

func (h *Handlers) stageDrop(shelf *mailbox.Shelf) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, mailboxKey, ok := h.sessionMailbox(w, r)
		if !ok {
			h.reject(w, http.StatusUnauthorized, "stage", "unauthorized")
			return
		}
		if mailboxKey == "" {
			h.reject(w, http.StatusForbidden, "stage", "forbidden")
			return
		}
		sender, err := mailboxclient.ParseRecipientKey(mailboxKey)
		if err != nil {
			h.reject(w, http.StatusForbidden, "stage", "forbidden")
			return
		}
		if header := r.Header.Get(MailboxKeyHeader); header != "" && header != mailboxKey {
			h.reject(w, http.StatusForbidden, "stage", "forbidden")
			return
		}
		body, ok := h.readBodyLimit(w, r, "stage", mailboxStageBodyLimit(h.lim().cfg.MaxBodyBytes))
		if !ok {
			return
		}
		id, err := mailboxclient.ParseDropID(r.PathValue("id"))
		if err != nil {
			h.reject(w, mailboxHTTPStatus(err), "stage", mailboxclient.Class(err))
			return
		}
		slot, blob, err := mailboxclient.DecodeStage(body)
		if err != nil {
			h.reject(w, mailboxHTTPStatus(err), "stage", mailboxclient.Class(err))
			return
		}
		fp, valid := mailboxclient.BlobFingerprint(blob)
		want := mailboxclient.FingerprintOf(sender)
		if !valid || subtle.ConstantTimeCompare(fp[:], want[:]) != 1 {
			h.reject(w, http.StatusForbidden, "stage", "forbidden")
			return
		}
		if err := shelf.Stage(r.Context(), id, slot, blob); err != nil {
			h.reject(w, mailboxHTTPStatus(err), "stage", mailboxclient.Class(err))
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}

func (h *Handlers) pullSlot(shelf *mailbox.Shelf) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := h.sessionMailbox(w, r); !ok {
			h.reject(w, http.StatusUnauthorized, "pull", "unauthorized")
			return
		}
		slot, err := mailboxclient.ParseSlot(r.PathValue("slot"))
		if err != nil {
			h.reject(w, mailboxHTTPStatus(err), "pull", mailboxclient.Class(err))
			return
		}
		if !h.requireMailboxOwner(w, r, "pull", slot) {
			return
		}
		rows, err := shelf.Pull(r.Context(), slot, h.clock())
		if err != nil {
			h.reject(w, mailboxHTTPStatus(err), "pull", mailboxclient.Class(err))
			return
		}
		out, err := mailboxclient.EncodePull(rows)
		if err != nil {
			h.reject(w, http.StatusInternalServerError, "pull", "unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	}
}

func (h *Handlers) deleteDrop(shelf *mailbox.Shelf) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := mailboxclient.ParseDropID(r.PathValue("id"))
		if err != nil {
			h.reject(w, mailboxHTTPStatus(err), "delete", mailboxclient.Class(err))
			return
		}
		slot, err := shelf.SlotOfID(r.Context(), id)
		if err != nil {
			if _, ok := h.requireSession(w, r, "delete"); !ok {
				return
			}
			if err := shelf.Delete(r.Context(), id); err != nil {
				h.reject(w, mailboxHTTPStatus(err), "delete", mailboxclient.Class(err))
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if !h.requireMailboxOwner(w, r, "delete", slot) {
			return
		}
		if err := shelf.Delete(r.Context(), id); err != nil {
			h.reject(w, mailboxHTTPStatus(err), "delete", mailboxclient.Class(err))
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}

// mailboxHTTPStatus maps mailbox domain errors to HTTP status codes.
// Mapping stays in the connector. Domain packages return sentinel errors.
func mailboxHTTPStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, mailboxclient.ErrConflict):
		return http.StatusConflict
	case errors.Is(err, mailboxclient.ErrOff),
		errors.Is(err, mailboxclient.ErrNoKey),
		errors.Is(err, mailboxclient.ErrBusy),
		errors.Is(err, mailboxclient.ErrHeld),
		errors.Is(err, mailboxclient.ErrTooBig),
		errors.Is(err, mailboxclient.ErrInvalid),
		errors.Is(err, mailboxclient.ErrUnauth):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

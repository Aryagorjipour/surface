package connectorclient

import (
	"errors"
	"net/http"
)

var (
	// ErrInvalid is returned when a request argument is missing or malformed.
	ErrInvalid = errors.New("invalid request")
	// ErrUnauthorized is returned when the join token or session token is missing or rejected.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrForbidden is returned when the connector refuses the call for this identity.
	ErrForbidden = errors.New("forbidden")
	// ErrNotFound is returned when the peer, request, or drop is missing.
	ErrNotFound = errors.New("not found")
	// ErrConflict is returned when the connector refuses the call because of current state.
	ErrConflict = errors.New("conflict")
	// ErrRateLimited is returned when a source or identity rate limit refuses the call.
	ErrRateLimited = errors.New("too many requests")
	// ErrUnavailable is returned when the connector fails for any other reason.
	ErrUnavailable = errors.New("unavailable")
	// ErrRelayNotEntitled is returned when the identity has no active paid or enterprise relay entitlement.
	ErrRelayNotEntitled = errors.New("relay requires an active paid or enterprise entitlement")
	// ErrRelayNotConfigured is returned when the connector is not issuing TURN credentials.
	ErrRelayNotConfigured = errors.New("relay credential issuance is not configured")
)

func mapStatus(code int) error {
	switch code {
	case http.StatusOK, http.StatusCreated:
		return nil
	case http.StatusBadRequest:
		return ErrInvalid
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusConflict:
		return ErrConflict
	case http.StatusTooManyRequests:
		return ErrRateLimited
	default:
		return ErrUnavailable
	}
}

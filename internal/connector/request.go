package connector

import "errors"

var (
	// ErrAlreadyResolved is returned when accept or reject is applied after a decision.
	ErrAlreadyResolved = errors.New("already resolved")
	// ErrInvalidTransition is returned when the request cannot take the requested action.
	ErrInvalidTransition = errors.New("invalid transition")
)

// StepFrom returns the next request status for action.
// A pending request accepts or rejects. Any other combination is a domain error.
func StepFrom(status, action string) (string, error) {
	switch action {
	case "accept":
		if status == "pending" {
			return "accepted", nil
		}
	case "reject":
		if status == "pending" {
			return "rejected", nil
		}
	}
	if status == "accepted" || status == "rejected" {
		return status, ErrAlreadyResolved
	}
	return status, ErrInvalidTransition
}

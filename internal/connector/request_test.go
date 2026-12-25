package connector

import (
	"errors"
	"testing"
)

func TestStepFromPending(t *testing.T) {
	next, err := StepFrom("pending", "accept")
	if err != nil || next != "accepted" {
		t.Fatalf("accept pending: %q %v", next, err)
	}
	next, err = StepFrom("pending", "reject")
	if err != nil || next != "rejected" {
		t.Fatalf("reject pending: %q %v", next, err)
	}
}

func TestStepFromAlreadyResolved(t *testing.T) {
	for _, status := range []string{"accepted", "rejected"} {
		next, err := StepFrom(status, "accept")
		if next != status || !errors.Is(err, ErrAlreadyResolved) {
			t.Fatalf("accept %s: %q %v", status, next, err)
		}
		next, err = StepFrom(status, "reject")
		if next != status || !errors.Is(err, ErrAlreadyResolved) {
			t.Fatalf("reject %s: %q %v", status, next, err)
		}
	}
}

func TestStepFromInvalidTransition(t *testing.T) {
	next, err := StepFrom("pending", "hold")
	if next != "pending" || !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("unknown action: %q %v", next, err)
	}
	next, err = StepFrom("expired", "accept")
	if next != "expired" || !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("unknown status: %q %v", next, err)
	}
}

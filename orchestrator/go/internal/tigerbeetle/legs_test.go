package tigerbeetle

import (
	"strings"
	"testing"
)

func validLegs() []LinkedLeg {
	return []LinkedLeg{
		{ID: 1001, DebitAccountID: 1, CreditAccountID: 2, Amount: 5000, Code: 1}, // principal
		{ID: 1002, DebitAccountID: 1, CreditAccountID: 3, Amount: 150, Code: 2},  // fee
		{ID: 1003, DebitAccountID: 1, CreditAccountID: 4, Amount: 75, Code: 3},   // tax
	}
}

func TestValidateLinkedLegsValid(t *testing.T) {
	if err := validateLinkedLegs(validLegs()); err != nil {
		t.Fatalf("valid legs rejected: %v", err)
	}
}

func TestValidateLinkedLegsTooFew(t *testing.T) {
	single := validLegs()[:1]
	err := validateLinkedLegs(single)
	if err == nil || !strings.Contains(err.Error(), "at least 2 legs") {
		t.Fatalf("expected too-few-legs error, got %v", err)
	}
	if err := validateLinkedLegs(nil); err == nil {
		t.Fatal("nil legs accepted")
	}
}

func TestValidateLinkedLegsZeroID(t *testing.T) {
	legs := validLegs()
	legs[1].ID = 0
	if err := validateLinkedLegs(legs); err == nil || !strings.Contains(err.Error(), "non-zero") {
		t.Fatalf("expected zero-ID error, got %v", err)
	}
}

func TestValidateLinkedLegsDuplicateID(t *testing.T) {
	legs := validLegs()
	legs[2].ID = legs[0].ID
	err := validateLinkedLegs(legs)
	if err == nil || !strings.Contains(err.Error(), "duplicate transfer ID") {
		t.Fatalf("expected duplicate-ID error, got %v", err)
	}
}

func TestValidateLinkedLegsZeroAmount(t *testing.T) {
	legs := validLegs()
	legs[0].Amount = 0
	if err := validateLinkedLegs(legs); err == nil || !strings.Contains(err.Error(), "amount must be non-zero") {
		t.Fatalf("expected zero-amount error, got %v", err)
	}
}

func TestValidateLinkedLegsSelfTransfer(t *testing.T) {
	legs := validLegs()
	legs[1].CreditAccountID = legs[1].DebitAccountID
	if err := validateLinkedLegs(legs); err == nil || !strings.Contains(err.Error(), "identical") {
		t.Fatalf("expected self-transfer error, got %v", err)
	}
}

func TestValidateLinkedLegsBatchLimit(t *testing.T) {
	legs := make([]LinkedLeg, 8191)
	for i := range legs {
		legs[i] = LinkedLeg{ID: uint64(i + 1), DebitAccountID: 1, CreditAccountID: 2, Amount: 1, Code: 1}
	}
	if err := validateLinkedLegs(legs); err == nil || !strings.Contains(err.Error(), "8190") {
		t.Fatalf("expected batch-limit error, got %v", err)
	}
}

// The default build (no -tags tigerbeetle) must still validate legs before
// failing honestly with ErrUnavailable — malformed requests must be rejected
// identically in both builds.
func TestValidateLinkedLegsBoundary8190OK(t *testing.T) {
	legs := make([]LinkedLeg, 8190)
	for i := range legs {
		legs[i] = LinkedLeg{ID: uint64(i + 1), DebitAccountID: 1, CreditAccountID: 2, Amount: 1, Code: 1}
	}
	if err := validateLinkedLegs(legs); err != nil {
		t.Fatalf("8190 legs (batch limit) rejected: %v", err)
	}
}

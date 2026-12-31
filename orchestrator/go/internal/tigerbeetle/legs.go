package tigerbeetle

// Linked (atomic) multi-leg transfers (Round 36).
//
// A real money movement is rarely two accounts: principal + platform fee +
// tax + escrow hold are separate legs that must ALL post or ALL fail.
// Issuing them as independent transfers is the classic partial-failure bug:
// leg 1 posts, leg 3 rejects, and the ledger now says the customer paid but
// the fee never moved — the exact class of incident that destroys
// confidence in a financial platform.
//
// TigerBeetle's Linked flag makes a batch of transfers atomic: the cluster
// commits the whole chain or none of it. This file holds the untagged
// validation shared by the real client (client_tigerbeetle.go) and the
// default-build stub (client_stub.go).

import "fmt"

// LinkedLeg is one leg of an atomic multi-leg transfer.
type LinkedLeg struct {
	ID              uint64
	DebitAccountID  uint64
	CreditAccountID uint64
	Amount          uint64
	// Code is the per-leg transfer code (e.g. principal=1, fee=2, tax=3) —
	// legs are distinguishable in the ledger, which is what makes
	// reconciliation of the components possible after the atomic commit.
	Code uint32
}

// validateLinkedLegs enforces the contract the cluster cannot: at least two
// legs (a single leg is a plain CreateTransfer), non-zero unique IDs,
// non-zero amounts, and no self-transfers.
func validateLinkedLegs(legs []LinkedLeg) error {
	if len(legs) < 2 {
		return fmt.Errorf("linked transfer requires at least 2 legs, got %d — "+
			"use CreateTransfer for a single leg", len(legs))
	}
	if len(legs) > 8190 {
		return fmt.Errorf("linked transfer has %d legs; TigerBeetle batch limit is 8190", len(legs))
	}
	seen := make(map[uint64]bool, len(legs))
	for i, leg := range legs {
		if leg.ID == 0 {
			return fmt.Errorf("leg %d: ID must be non-zero", i)
		}
		if seen[leg.ID] {
			return fmt.Errorf("leg %d: duplicate transfer ID %d — idempotency "+
				"requires unique IDs per leg", i, leg.ID)
		}
		seen[leg.ID] = true
		if leg.Amount == 0 {
			return fmt.Errorf("leg %d: amount must be non-zero", i)
		}
		if leg.DebitAccountID == leg.CreditAccountID {
			return fmt.Errorf("leg %d: debit and credit account are identical", i)
		}
	}
	return nil
}

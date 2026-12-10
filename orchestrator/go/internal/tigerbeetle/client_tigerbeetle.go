//go:build tigerbeetle

// Real TigerBeetle client backed by github.com/tigerbeetle/tigerbeetle-go.
// This file is only compiled with `-tags tigerbeetle` because tigerbeetle-go
// links against the TigerBeetle native (cgo) static library.
package tigerbeetle

import (
	"context"
	"fmt"

	tb "github.com/tigerbeetle/tigerbeetle-go"
)

// Client wraps the native TigerBeetle client.
type Client struct {
	client tb.Client
}

// NewClient connects to a TigerBeetle cluster.
func NewClient(addresses []string, clusterID uint64) (*Client, error) {
	if len(addresses) == 0 || addresses[0] == "" {
		return nil, fmt.Errorf("at least one TigerBeetle address is required")
	}
	c, err := tb.NewClient(tb.ToUint128(clusterID), addresses)
	if err != nil {
		return nil, fmt.Errorf("connect TigerBeetle cluster: %w", err)
	}
	return &Client{client: c}, nil
}

// CreateAccount creates a ledger account and returns any per-account errors.
func (c *Client) CreateAccount(ctx context.Context, id uint64, ledger, code uint32) error {
	results, err := c.client.CreateAccounts([]tb.Account{
		{ID: tb.ToUint128(id), Ledger: ledger, Code: uint16(code)},
	})
	if err != nil {
		return fmt.Errorf("tigerbeetle CreateAccounts: %w", err)
	}
	for _, r := range results {
		return fmt.Errorf("tigerbeetle account %d rejected: status %d", id, uint32(r.Status))
	}
	return nil
}

// CreateTransfer creates a transfer between two accounts.
func (c *Client) CreateTransfer(ctx context.Context, id, debitAccountID, creditAccountID, amount uint64, ledger, code uint32) error {
	results, err := c.client.CreateTransfers([]tb.Transfer{
		{
			ID:              tb.ToUint128(id),
			DebitAccountID:  tb.ToUint128(debitAccountID),
			CreditAccountID: tb.ToUint128(creditAccountID),
			Amount:          tb.ToUint128(amount),
			Ledger:          ledger,
			Code:            uint16(code),
		},
	})
	if err != nil {
		return fmt.Errorf("tigerbeetle CreateTransfers: %w", err)
	}
	for _, r := range results {
		return fmt.Errorf("tigerbeetle transfer %d rejected: status %d", id, uint32(r.Status))
	}
	return nil
}

// CreateLinkedTransfers posts a multi-leg money movement as ONE atomic unit
// (Round 36). Every leg except the last carries the Linked flag: the
// cluster commits the entire chain or rejects it entirely — a fee leg can
// never post without its principal leg. Per-leg rejections fail the whole
// call with the offending index.
func (c *Client) CreateLinkedTransfers(ctx context.Context, legs []LinkedLeg, ledger uint32) error {
	if err := validateLinkedLegs(legs); err != nil {
		return err
	}
	transfers := make([]tb.Transfer, len(legs))
	for i, leg := range legs {
		t := tb.Transfer{
			ID:              tb.ToUint128(leg.ID),
			DebitAccountID:  tb.ToUint128(leg.DebitAccountID),
			CreditAccountID: tb.ToUint128(leg.CreditAccountID),
			Amount:          tb.ToUint128(leg.Amount),
			Ledger:          ledger,
			Code:            uint16(leg.Code),
		}
		if i < len(legs)-1 {
			t.Flags = tb.TransferFlags{Linked: true}.ToUint16()
		}
		transfers[i] = t
	}
	results, err := c.client.CreateTransfers(transfers)
	if err != nil {
		return fmt.Errorf("tigerbeetle CreateLinkedTransfers: %w", err)
	}
	// tigerbeetle-go v0.17.9 does not expose the rejected leg index in
	// CreateTransferResult (only Timestamp/Status). Results are returned in
	// the order legs were rejected, and a linked chain is all-or-nothing —
	// report the first rejection with its position in the rejection list.
	for i, r := range results {
		return fmt.Errorf("tigerbeetle linked transfer rejected (rejection %d of %d, chain rolled back): status %d",
			i+1, len(results), uint32(r.Status))
	}
	return nil
}

// Health performs a cheap Nop request against the cluster.
func (c *Client) Health(ctx context.Context) error {
	if err := c.client.Nop(); err != nil {
		return fmt.Errorf("tigerbeetle health nop: %w", err)
	}
	return nil
}

// Close releases the native client.
func (c *Client) Close() error {
	c.client.Close()
	return nil
}

//go:build !tigerbeetle

package tigerbeetle

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The default build (no -tags tigerbeetle) must still validate legs before
// failing honestly with ErrUnavailable — malformed requests must be rejected
// identically in both builds.
func TestStubValidatesLegsThenFailsClosed(t *testing.T) {
	c, err := NewClient([]string{"127.0.0.1:3000"}, 0)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	bad := validLegs()
	bad[0].Amount = 0
	if err := c.CreateLinkedTransfers(context.Background(), bad, 1); err == nil ||
		!strings.Contains(err.Error(), "amount must be non-zero") {
		t.Fatalf("stub skipped validation: %v", err)
	}
	err = c.CreateLinkedTransfers(context.Background(), validLegs(), 1)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable for valid legs in default build, got %v", err)
	}
}

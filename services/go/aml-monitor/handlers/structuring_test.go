package handlers

import (
	"testing"
	"time"
)

func structTxn(account string, amount float64, at time.Time) TxnView {
	return TxnView{
		AccountID:    account,
		Counterparty: "CP-1",
		Currency:     "NGN",
		Amount:       amount,
		Timestamp:    at,
	}
}

func TestDetectStructuring(t *testing.T) {
	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	cfg := DefaultStructuringConfig()

	tests := []struct {
		name       string
		txns       []TxnView
		suspected  bool
		score      int
		count      int
	}{
		{
			name: "classic smurfing: 3 x 8M in 6h aggregates 24M",
			txns: []TxnView{
				structTxn("A", 8_000_000, base.Add(-6*time.Hour)),
				structTxn("A", 8_000_000, base.Add(-3*time.Hour)),
				structTxn("A", 8_000_000, base),
			},
			suspected: true,
			score:     75,
			count:     3,
		},
		{
			name: "single transaction is never structuring",
			txns: []TxnView{
				structTxn("A", 9_500_000, base),
			},
			suspected: false,
			score:     0,
			count:     1,
		},
		{
			name: "above-threshold transactions are CTR business, not structuring",
			txns: []TxnView{
				structTxn("A", 12_000_000, base.Add(-2*time.Hour)),
				structTxn("A", 15_000_000, base),
			},
			suspected: false,
			score:     0,
			count:     0,
		},
		{
			name: "below-band transactions ignored",
			txns: []TxnView{
				structTxn("A", 2_000_000, base.Add(-5*time.Hour)),
				structTxn("A", 3_000_000, base.Add(-2*time.Hour)),
				structTxn("A", 4_000_000, base),
			},
			suspected: false,
			score:     0,
			count:     0,
		},
		{
			name: "non-NGN currency out of scope",
			txns: []TxnView{
				{AccountID: "A", Currency: "USD", Amount: 9000, Timestamp: base.Add(-3 * time.Hour)},
				{AccountID: "A", Currency: "USD", Amount: 9000, Timestamp: base},
			},
			suspected: false,
			score:     0,
			count:     0,
		},
		{
			name: "count met but aggregate under 2x threshold: not structuring",
			txns: []TxnView{
				structTxn("A", 7_500_000, base.Add(-4*time.Hour)),
				structTxn("A", 7_500_000, base.Add(-2*time.Hour)),
				structTxn("A", 1_000_000, base), // below band — excluded
			},
			suspected: false,
			score:     0,
			count:     2,
		},
		{
			name: "old transactions outside the window do not count",
			txns: []TxnView{
				structTxn("A", 9_000_000, base.Add(-48*time.Hour)),
				structTxn("A", 9_000_000, base.Add(-30*time.Hour)),
				structTxn("A", 9_000_000, base),
			},
			suspected: false,
			score:     0,
			count:     1,
		},
		{
			name: "four in-band transfers with big aggregate",
			txns: []TxnView{
				structTxn("A", 9_000_000, base.Add(-8*time.Hour)),
				structTxn("A", 9_500_000, base.Add(-6*time.Hour)),
				structTxn("A", 8_000_000, base.Add(-4*time.Hour)),
				structTxn("A", 9_900_000, base),
			},
			suspected: true,
			score:     75,
			count:     4,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := DetectStructuring(tc.txns, cfg)
			if res.Suspected != tc.suspected {
				t.Errorf("suspected = %v, want %v (reason: %s)", res.Suspected, tc.suspected, res.Reason)
			}
			if res.Score != tc.score {
				t.Errorf("score = %d, want %d", res.Score, tc.score)
			}
			if res.Transactions != tc.count {
				t.Errorf("transactions = %d, want %d", res.Transactions, tc.count)
			}
			if res.ThresholdNGN <= 0 {
				t.Errorf("threshold must be positive, got %v", res.ThresholdNGN)
			}
		})
	}
}

func TestDetectStructuringEmpty(t *testing.T) {
	res := DetectStructuring(nil, DefaultStructuringConfig())
	if res.Suspected || res.Score != 0 {
		t.Errorf("empty slice must not suspect, got %+v", res)
	}
}

func TestDetectStructuringFanOut(t *testing.T) {
	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	cfg := DefaultStructuringConfig()
	txn := func(cp string, amount float64, at time.Time) TxnView {
		return TxnView{AccountID: "A", Counterparty: cp, Currency: "NGN",
			Amount: amount, Timestamp: at}
	}

	t.Run("fan-out across 4 counterparties is caught", func(t *testing.T) {
		txns := []TxnView{
			txn("CP-1", 9_900_000, base.Add(-8*time.Hour)),
			txn("CP-2", 9_500_000, base.Add(-6*time.Hour)),
			txn("CP-3", 9_000_000, base.Add(-4*time.Hour)),
			txn("CP-4", 8_500_000, base),
		}
		// Base rule sees at most 1 per counterparty — not suspected there.
		for _, cp := range []string{"CP-1", "CP-2", "CP-3", "CP-4"} {
			single := []TxnView{}
			for _, x := range txns {
				if x.Counterparty == cp {
					single = append(single, x)
				}
			}
			if DetectStructuring(single, cfg).Suspected {
				t.Fatalf("base rule should NOT suspect single-counterparty slice for %s", cp)
			}
		}
		res := DetectStructuringFanOut(txns, cfg)
		if !res.Suspected || res.Score != 80 {
			t.Errorf("fan-out must suspect with score 80, got %+v", res)
		}
		if res.Transactions != 4 {
			t.Errorf("transactions = %d, want 4", res.Transactions)
		}
	})

	t.Run("single counterparty defers to base rule", func(t *testing.T) {
		txns := []TxnView{
			txn("CP-1", 9_000_000, base.Add(-4*time.Hour)),
			txn("CP-1", 9_000_000, base.Add(-2*time.Hour)),
			txn("CP-1", 9_000_000, base),
		}
		res := DetectStructuringFanOut(txns, cfg)
		if res.Suspected {
			t.Errorf("single-counterparty flow must defer, got %+v", res)
		}
	})

	t.Run("aggregate under multiple not suspected", func(t *testing.T) {
		txns := []TxnView{
			txn("CP-1", 7_500_000, base.Add(-3*time.Hour)),
			txn("CP-2", 7_500_000, base),
		}
		if res := DetectStructuringFanOut(txns, cfg); res.Suspected {
			t.Errorf("15M aggregate across 2 must not suspect, got %+v", res)
		}
	})

	t.Run("empty and non-NGN inert", func(t *testing.T) {
		if res := DetectStructuringFanOut(nil, cfg); res.Suspected {
			t.Errorf("nil must not suspect, got %+v", res)
		}
		usd := []TxnView{{AccountID: "A", Counterparty: "CP-1", Currency: "USD",
			Amount: 9000, Timestamp: base}}
		if res := DetectStructuringFanOut(usd, cfg); res.Suspected {
			t.Errorf("USD must not suspect, got %+v", res)
		}
	})
}

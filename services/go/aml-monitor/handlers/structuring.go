package handlers

// Deterministic structuring (smurfing) detection — Round 33, W17.
//
// The ML score is a black box; NFIU examiners ask for the EXPLAINABLE
// pattern: repeated transactions deliberately sized just under the CTR
// reporting threshold (₦10M) to avoid triggering a report. That pattern is
// deterministic and cheap to compute — it should never depend on a model.
//
// Pattern (per account+counterparty window):
//   * >= minTransactions transactions within the window
//   * EVERY transaction in [bandLow*threshold, threshold) — just under CTR
//   * aggregate >= aggregateMultiple*threshold (the structuring point: the
//     sum WOULD have been reportable had it moved as one transfer)
//
// Honesty: this flags a PATTERN for analyst review (an STR candidate), it
// never auto-blocks; single transactions and non-NGN flows are out of scope
// (the CTR rule is NGN-denominated).

import (
	"strings"
	"time"
)

// TxnView is the minimal transaction shape the heuristic needs.
type TxnView struct {
	AccountID    string
	Counterparty string
	Currency     string
	Amount       float64
	Timestamp    time.Time
}

// StructuringConfig tunes the heuristic; defaults follow NFIU practice.
type StructuringConfig struct {
	Window             time.Duration // lookback window (default 24h)
	MinTransactions    int           // minimum count in-window (default 3)
	BandLowFraction    float64       // lower edge of the under-CTR band (0.7)
	AggregateMultiple  float64       // aggregate >= multiple * threshold (2.0)
}

// DefaultStructuringConfig returns the production defaults.
func DefaultStructuringConfig() StructuringConfig {
	return StructuringConfig{
		Window:            24 * time.Hour,
		MinTransactions:   3,
		BandLowFraction:   0.7,
		AggregateMultiple: 2.0,
	}
}

// StructuringResult reports the heuristic outcome for one window.
type StructuringResult struct {
	Suspected    bool      `json:"suspected"`
	Score        int       `json:"score"` // 0 | 75 — analyst-review signal
	Transactions int       `json:"transactions"`
	AggregateNGN float64   `json:"aggregate_ngn"`
	WindowEnd    time.Time `json:"window_end"`
	ThresholdNGN float64   `json:"threshold_ngn"`
	Reason       string    `json:"reason,omitempty"`
}

// DetectStructuring evaluates one account+counterparty slice (already
// grouped by the caller) against the just-under-CTR pattern. The slice may
// span any period; only transactions inside the most recent window ending
// at the latest transaction count.
func DetectStructuring(txns []TxnView, cfg StructuringConfig) StructuringResult {
	threshold := ctrThresholdNGN()
	res := StructuringResult{ThresholdNGN: threshold}

	var latest time.Time
	ngn := make([]TxnView, 0, len(txns))
	for _, t := range txns {
		if !strings.EqualFold(strings.TrimSpace(t.Currency), "NGN") {
			continue
		}
		ngn = append(ngn, t)
		if t.Timestamp.After(latest) {
			latest = t.Timestamp
		}
	}
	if len(ngn) == 0 {
		res.Reason = "no NGN transactions in slice"
		return res
	}
	res.WindowEnd = latest

	windowStart := latest.Add(-cfg.Window)
	bandLow := cfg.BandLowFraction * threshold
	count := 0
	aggregate := 0.0
	for _, t := range ngn {
		if t.Timestamp.Before(windowStart) {
			continue
		}
		if t.Amount >= bandLow && t.Amount < threshold {
			count++
			aggregate += t.Amount
		}
	}
	res.Transactions = count
	res.AggregateNGN = aggregate

	if count < cfg.MinTransactions {
		res.Reason = "fewer than the minimum in-band transactions in window"
		return res
	}
	if aggregate < cfg.AggregateMultiple*threshold {
		res.Reason = "in-band aggregate below the structuring multiple"
		return res
	}
	res.Suspected = true
	res.Score = 75
	res.Reason = "repeated transfers just under the CTR threshold whose " +
		"aggregate exceeds it — classic structuring; analyst review for STR"
	return res
}

// DetectStructuringFanOut is the cross-counterparty variant (Round 34, R6,
// closing the W17 residual): the base rule groups account+counterparty, so
// an account splitting just-under-threshold transfers across MANY different
// counterparties in one day evaded it. This function groups by ACCOUNT
// ONLY — same band, same window, same aggregate logic — and additionally
// reports the counterparty spread, which is itself the smoking gun.
func DetectStructuringFanOut(txns []TxnView, cfg StructuringConfig) StructuringResult {
	threshold := ctrThresholdNGN()
	res := StructuringResult{ThresholdNGN: threshold}

	var latest time.Time
	ngn := make([]TxnView, 0, len(txns))
	for _, t := range txns {
		if !strings.EqualFold(strings.TrimSpace(t.Currency), "NGN") {
			continue
		}
		ngn = append(ngn, t)
		if t.Timestamp.After(latest) {
			latest = t.Timestamp
		}
	}
	if len(ngn) == 0 {
		res.Reason = "no NGN transactions in slice"
		return res
	}
	res.WindowEnd = latest

	windowStart := latest.Add(-cfg.Window)
	bandLow := cfg.BandLowFraction * threshold
	count := 0
	aggregate := 0.0
	counterparties := map[string]bool{}
	for _, t := range ngn {
		if t.Timestamp.Before(windowStart) {
			continue
		}
		if t.Amount >= bandLow && t.Amount < threshold {
			count++
			aggregate += t.Amount
			counterparties[t.Counterparty] = true
		}
	}
	res.Transactions = count
	res.AggregateNGN = aggregate

	if count < cfg.MinTransactions {
		res.Reason = "fewer than the minimum in-band transactions in window"
		return res
	}
	if len(counterparties) < 2 {
		res.Reason = "single counterparty — the base structuring rule applies instead"
		return res
	}
	if aggregate < cfg.AggregateMultiple*threshold {
		res.Reason = "in-band aggregate below the structuring multiple"
		return res
	}
	res.Suspected = true
	res.Score = 80 // higher than the base rule: fan-out is deliberate evasion
	res.Reason = "transfers just under the CTR threshold spread across " +
		"multiple counterparties whose aggregate exceeds it — structuring " +
		"fan-out; analyst review for STR"
	return res
}

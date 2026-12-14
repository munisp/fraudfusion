package main

import "testing"

func TestDomesticCurrency(t *testing.T) {
	old, threshold := homeCurrency, highValueThreshold
	defer func() { homeCurrency, highValueThreshold = old, threshold }()
	t.Setenv("HOME_CURRENCY", "stn")
	t.Setenv("HIGH_VALUE_THRESHOLD", "500")
	t.Setenv("HIGH_VALUE_THRESHOLD_EUR", "2000")
	homeCurrency, highValueThreshold = marketPolicy()
	for _, c := range []struct {
		code   string
		amount float64
		score  int
	}{
		{"STN", 499, 0}, {"stn", 500, 25}, {"EUR", 1000, 15},
	} {
		score, _ := calculateTransactionRisk(transactionRequest{Currency: c.code, Amount: c.amount}, 0, 0)
		if score != c.score {
			t.Errorf("%+v got %d", c, score)
		}
	}
}

func TestMarketNeedsLocalThreshold(t *testing.T) {
	t.Setenv("HOME_CURRENCY", "KES")
	t.Setenv("HIGH_VALUE_THRESHOLD", "")
	defer func() {
		if recover() == nil {
			t.Fatal("missing threshold accepted")
		}
	}()
	marketPolicy()
}

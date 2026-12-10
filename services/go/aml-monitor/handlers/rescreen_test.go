package handlers

import (
	"testing"
	"time"
)

func testWatchlist() *Watchlist {
	return &Watchlist{
		Version: "test-v1",
		Entries: []WatchlistEntry{
			{Name: "Sanctioned Person", ListName: "UNSC"},
			{Name: "PEP Example", ListName: "DOMESTIC-PEP"},
		},
	}
}

func TestRescreenCustomers(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	wl := testWatchlist()

	t.Run("new match surfaces only on delta", func(t *testing.T) {
		roster := []EnrolledCustomer{
			{CustomerID: "c1", FullName: "Sanctioned Person"},
			{CustomerID: "c2", FullName: "Clean Citizen"},
		}
		report := RescreenCustomers(roster, wl, now)
		if report.TotalScreened != 2 {
			t.Fatalf("total = %d, want 2", report.TotalScreened)
		}
		if len(report.NewMatches) != 1 {
			t.Fatalf("new matches = %d, want 1", len(report.NewMatches))
		}
		m := report.NewMatches[0]
		if m.CustomerID != "c1" || m.Change != "new_match" || m.MatchedList != "UNSC" {
			t.Errorf("unexpected match: %+v", m)
		}
		if report.StillClean != 1 {
			t.Errorf("still clean = %d, want 1", report.StillClean)
		}

		// Second screen with recorded state: no new match.
		roster[0].MatchedAtLastScreen = "UNSC"
		again := RescreenCustomers(roster, wl, now)
		if len(again.NewMatches) != 0 {
			t.Errorf("second screen surfaced %d new matches, want 0", len(again.NewMatches))
		}
		if again.StillMatched != 1 {
			t.Errorf("still matched = %d, want 1", again.StillMatched)
		}
	})

	t.Run("cleared customer recorded after list update", func(t *testing.T) {
		roster := []EnrolledCustomer{
			{CustomerID: "c1", FullName: "Sanctioned Person", MatchedAtLastScreen: "UNSC"},
		}
		empty := &Watchlist{Version: "v2", Entries: []WatchlistEntry{{Name: "Someone Else", ListName: "UNSC"}}}
		report := RescreenCustomers(roster, empty, now)
		if len(report.Cleared) != 1 || report.Cleared[0].CustomerID != "c1" {
			t.Fatalf("expected c1 cleared, got %+v", report.Cleared)
		}
	})

	t.Run("match on a different list re-triages", func(t *testing.T) {
		roster := []EnrolledCustomer{
			{CustomerID: "c1", FullName: "PEP Example", MatchedAtLastScreen: "UNSC"},
		}
		report := RescreenCustomers(roster, wl, now)
		if len(report.NewMatches) != 1 || report.NewMatches[0].MatchedList != "DOMESTIC-PEP" {
			t.Fatalf("expected DOMESTIC-PEP re-triage, got %+v", report.NewMatches)
		}
	})

	t.Run("empty roster and nil watchlist are safe", func(t *testing.T) {
		report := RescreenCustomers(nil, nil, now)
		if report.TotalScreened != 0 || len(report.NewMatches) != 0 {
			t.Errorf("empty inputs must be inert, got %+v", report)
		}
	})
}

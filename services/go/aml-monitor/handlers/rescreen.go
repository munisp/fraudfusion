package handlers

// Ongoing customer monitoring (Round 34, R4).
//
// KYC is a point-in-time check; sanctions and PEP lists move. A customer
// clean at onboarding can appear on a list six months later, and MLPPA
// expects ongoing screening — not just onboarding screening. This module
// is the batch re-screen: take the enrolled customer roster, re-match every
// name against the CURRENT watchlist snapshot, and report only what CHANGED
// since the last roster state (a name that now matches is an alert; a name
// that stopped matching after a list update is recorded as cleared, so the
// analyst never chases ghosts).
//
// Runs on a schedule (cron/k8s CronJob or the temporal orchestrator); the
// function itself is pure and testable: roster in, matches out.

import (
	"time"
)

// EnrolledCustomer is the minimal roster row re-screening needs.
type EnrolledCustomer struct {
	CustomerID string
	FullName   string
	// MatchedAtLastScreen records what the PREVIOUS screen concluded so
	// only deltas surface. Empty means "no recorded match".
	MatchedAtLastScreen string
}

// RescreenOutcome is one customer's delta after re-screening.
type RescreenOutcome struct {
	CustomerID    string    `json:"customer_id"`
	FullName      string    `json:"full_name"`
	Change        string    `json:"change"` // new_match | cleared | still_matched | still_clean
	MatchedList   string    `json:"matched_list,omitempty"`
	MatchedName   string    `json:"matched_name,omitempty"`
	MatchScore    float64   `json:"match_score,omitempty"`
	ScreenedAt    time.Time `json:"screened_at"`
}

// RescreenReport summarizes one batch run.
type RescreenReport struct {
	TotalScreened int               `json:"total_screened"`
	NewMatches    []RescreenOutcome `json:"new_matches"`
	Cleared       []RescreenOutcome `json:"cleared"`
	StillMatched  int               `json:"still_matched"`
	StillClean    int               `json:"still_clean"`
}

// RescreenCustomers re-matches the roster against the current watchlist.
// Only changes produce outcome rows in NewMatches/Cleared; steady states
// are counted, not listed (the analyst's queue stays signal-dense).
func RescreenCustomers(roster []EnrolledCustomer, wl *Watchlist,
	now time.Time) RescreenReport {
	report := RescreenReport{TotalScreened: len(roster)}
	for _, c := range roster {
		matches := wl.Match(c.FullName)
		var top *WatchlistMatch
		if len(matches) > 0 {
			top = &matches[0]
			for i := range matches {
				if matches[i].MatchScore > top.MatchScore {
					top = &matches[i]
				}
			}
		}
		previous := c.MatchedAtLastScreen
		switch {
		case top != nil && previous == "":
			report.NewMatches = append(report.NewMatches, RescreenOutcome{
				CustomerID: c.CustomerID, FullName: c.FullName,
				Change: "new_match", MatchedList: top.ListName,
				MatchedName: top.EntryName, MatchScore: top.MatchScore,
				ScreenedAt: now,
			})
		case top != nil && previous == top.ListName:
			report.StillMatched++
		case top != nil:
			// Matched before, but against a DIFFERENT list — treat as a new
			// match so the analyst re-triages against the new hit.
			report.NewMatches = append(report.NewMatches, RescreenOutcome{
				CustomerID: c.CustomerID, FullName: c.FullName,
				Change: "new_match", MatchedList: top.ListName,
				MatchedName: top.EntryName, MatchScore: top.MatchScore,
				ScreenedAt: now,
			})
		case top == nil && previous != "":
			report.Cleared = append(report.Cleared, RescreenOutcome{
				CustomerID: c.CustomerID, FullName: c.FullName,
				Change: "cleared", ScreenedAt: now,
			})
		default:
			report.StillClean++
		}
	}
	return report
}

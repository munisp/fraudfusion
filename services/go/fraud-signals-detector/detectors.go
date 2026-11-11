// Package detectors is the Go port of the FraudFusion fraud-signal detectors.
//
// Line-for-line port of services/python/fraud-signals/detectors.py. All four
// language ports (Python, TypeScript, Go, Rust) are pinned to the same parity
// contract: services/python/fraud-signals/fixtures/detector_cases.json.
// Any threshold change must land in all ports and regenerate the fixture.
package detectors

import (
	"encoding/json"
	"math"
	"sort"
	"time"
)

const (
	BlockMin   = 0.70
	ReviewMin  = 0.35

	StructuringBelowNgn      = 50_000.0
	AgentVelocitySpike       = 3.0
	LoanStackingLenders      = 3
	LoanStackingWindowDays   = 14
	MulePassThroughMin       = 0.85
	MuleFanInMin             = 5
	MuleHighRiskFanInMin     = 3
	GhostSharedAccountMin    = 2
	IssuanceOfficerZ         = 3.0
	IssuanceBeneficiaryBurstMin = 3
	HighValueSingleApprovalNgn  = 10_000_000.0
	SimStepupWindowHours     = 168.0
	SimStepupAmountMinNgn    = 100_000.0
	PostSwapCumulativeMinNgn = 250_000.0
	BehavioralZReview        = 3.0
	BehavioralZBlock         = 4.5
	BehavioralMinBaseline    = 10
	SubsidyMaxNgnPerHectare  = 150_000.0
	BecChangeToPayHours          = 72.0
	BustoutUtilizationPct        = 95.0
	BustoutUtilSlope3m           = 20.0
	BustoutInquiries90d          = 4
	BustoutMinSnapshots          = 6
	SynthCreditVelocityFirstYear = 6
	ProcurementSplitMin          = 3
	PromoDeviceRedemptions       = 3
	TbmlBenchmarkDeviationPct    = 25.0
	InsuranceProviderFanout      = 5
	TelcoIrsfCalls24h            = 50
	TelcoWangiriShortRatio       = 0.9
	VatCarouselTurnoverNgn       = 50_000_000.0
	RomanceMinTransfers          = 4
	AdCtitMedianSeconds          = 5.0
	AdMinCtitSamples             = 10
	CardImpossibleSpeedKmh       = 900.0
)

// Payload is a free-form detector input map.
type Payload map[string]any

// HistoryEvent is one stored fact about a subject.
type HistoryEvent struct {
	Payload   Payload `json:"payload"`
	CreatedAt string  `json:"created_at"`
}

// Factor is one explainable additive score contribution.
type Factor struct {
	Code   string  `json:"code"`
	Detail string  `json:"detail"`
	Weight float64 `json:"weight"`
}

// Result is the detector output: capped score, verdict band, factors.
type Result struct {
	Score   float64  `json:"score"`
	Verdict string   `json:"verdict"`
	Factors []Factor `json:"factors"`
}

func verdictOf(score float64) string {
	if score >= BlockMin {
		return "block"
	}
	if score >= ReviewMin {
		return "review"
	}
	return "clear"
}

func cap1(score float64) float64 {
	return math.Round(math.Min(score, 1.0)*1000) / 1000
}

func mkresult(score float64, factors []Factor) Result {
	s := cap1(score)
	return Result{Score: s, Verdict: verdictOf(s), Factors: factors}
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func truthy(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func windowDays(events []HistoryEvent, days int, now time.Time) []HistoryEvent {
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
	out := make([]HistoryEvent, 0, len(events))
	for _, e := range events {
		t, err := time.Parse(time.RFC3339, e.CreatedAt)
		if err != nil || !t.Before(cutoff) {
			out = append(out, e)
		}
	}
	return out
}

func payloadOf(events []HistoryEvent) []Payload {
	out := make([]Payload, 0, len(events))
	for _, e := range events {
		out = append(out, e.Payload)
	}
	return out
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}

// Detector evaluates one fraud pattern.
type Detector func(payload Payload, history []HistoryEvent, now time.Time) Result

// AppScam — authorized-push-payment / social-engineering scam.
func AppScam(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	if truthy(p["payee_is_new"]) {
		score += 0.20
		f = append(f, Factor{"new_payee", "first-ever transfer to this payee", 0.20})
	}
	if hours, ok := num(p["payee_age_hours"]); ok && hours < 1 {
		score += 0.15
		f = append(f, Factor{"payee_just_added", "payee added <1h before transfer", 0.15})
	}
	avg, hasAvg := num(p["customer_avg_amount"])
	amount, _ := num(p["amount_ngn"])
	if hasAvg && avg != 0 && amount > 8*avg {
		score += 0.20
		f = append(f, Factor{"amount_outlier", "amount >8x customer average", 0.20})
	}
	if s, ok := num(p["session_seconds"]); ok && s < 45 {
		score += 0.15
		f = append(f, Factor{"rushed_session", "transfer completed in <45s — coercion pattern", 0.15})
	}
	if truthy(p["device_is_new"]) {
		score += 0.10
		f = append(f, Factor{"new_device", "unrecognised device", 0.10})
	}
	if m, ok := num(p["payee_mule_score"]); ok && m >= ReviewMin {
		score += 0.25
		f = append(f, Factor{"payee_mule_like", "payee mule score elevated", 0.25})
	}
	if len(history) == 0 && !hasAvg {
		f = append(f, Factor{"history_unavailable", "no spending history supplied — amount-outlier signal skipped", 0})
	}
	return mkresult(score, f)
}

// Mule — money-mule account behaviour.
func Mule(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	txs := payloadOf(windowDays(history, 7, now))
	var inSum, outSum float64
	senders := map[string]bool{}
	risky := map[string]bool{}
	for _, t := range txs {
		amt, _ := num(t["amount_ngn"])
		switch t["direction"] {
		case "in":
			inSum += amt
			if cp := strOf(t["counterparty"]); cp != "" {
				senders[cp] = true
				if r, ok := num(t["counterparty_risk"]); ok && r >= ReviewMin {
					risky[cp] = true
				}
			}
		case "out":
			outSum += amt
		}
	}
	if inSum > 0 && outSum/inSum >= MulePassThroughMin {
		score += 0.35
		f = append(f, Factor{"pass_through", "most inbound funds forwarded within the window", 0.35})
	}
	if len(senders) >= MuleFanInMin {
		score += 0.25
		f = append(f, Factor{"fan_in", "many distinct senders in 7d", 0.25})
	}
	if len(risky) >= MuleHighRiskFanInMin {
		score += 0.30
		f = append(f, Factor{"high_risk_fan_in", "distinct senders with elevated own-risk scores", 0.30})
	}
	if d, ok := num(p["dormant_days_before"]); ok && d >= 90 && len(txs) > 0 {
		score += 0.20
		f = append(f, Factor{"dormancy_burst", "long dormancy then sudden activity", 0.20})
	}
	if s, ok := num(p["shared_device_accounts"]); ok && s >= 3 {
		score += 0.20
		f = append(f, Factor{"shared_device_cluster", "device shared with several accounts", 0.20})
	}
	if len(txs) == 0 {
		f = append(f, Factor{"history_unavailable", "no recent transfer events — behavioural signals skipped", 0})
	}
	return mkresult(score, f)
}

// Agent — agent-banking / mobile-money agent fraud.
func Agent(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	txs := payloadOf(windowDays(history, 1, now))
	baseline, _ := num(p["baseline_tx_per_day"])
	if baseline > 0 && float64(len(txs)) > AgentVelocitySpike*baseline {
		score += 0.25
		f = append(f, Factor{"velocity_spike", "transaction count far above baseline", 0.25})
	}
	near := 0
	for _, t := range txs {
		if t["type"] == "cash_out" {
			if a, ok := num(t["amount_ngn"]); ok &&
				a >= StructuringBelowNgn*0.9 && a < StructuringBelowNgn {
				near++
			}
		}
	}
	if near >= 3 {
		score += 0.35
		f = append(f, Factor{"structuring", "cash-outs clustered just below the reporting threshold", 0.35})
	}
	if d, ok := num(p["distance_from_registered_km"]); ok && d > 5 {
		score += 0.20
		f = append(f, Factor{"off_location", "operating far from registered location", 0.20})
	}
	if m, ok := num(p["float_mismatch_ngn"]); ok && math.Abs(m) > 100_000 {
		score += 0.25
		f = append(f, Factor{"float_diversion", "float/ledger mismatch", 0.25})
	}
	if len(txs) == 0 && baseline == 0 {
		f = append(f, Factor{"history_unavailable", "no agent activity history — velocity/structuring skipped", 0})
	}
	return mkresult(score, f)
}

// LoanStacking — cross-lender loan stacking / bust-out.
func LoanStacking(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	apps := payloadOf(windowDays(history, LoanStackingWindowDays, now))
	lenders := map[string]bool{}
	for _, a := range apps {
		if l := strOf(a["lender_id"]); l != "" {
			lenders[l] = true
		}
	}
	if len(lenders) >= LoanStackingLenders {
		score += 0.40
		f = append(f, Factor{"multi_lender_stack", "applications at many lenders in the window", 0.40})
	}
	if truthy(p["first_payment_default"]) {
		score += 0.35
		f = append(f, Factor{"first_payment_default", "prior loan defaulted on first payment (bust-out signal)", 0.35})
	}
	if truthy(p["thin_file"]) {
		score += 0.10
		f = append(f, Factor{"thin_file", "no credit history — synthetic-identity risk", 0.10})
	}
	if d, ok := num(p["document_authenticity_score"]); ok && d >= 50 {
		score += 0.25
		f = append(f, Factor{"forged_income_docs", "document engine authenticity score elevated (forgery suspected)", 0.25})
	}
	return mkresult(score, f)
}

// Issuance — insider-issued GENUINE documents (registry anomaly).
func Issuance(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	officerToday := len(windowDays(history, 1, now))
	peerMean, hasMean := num(p["peer_officer_mean_per_day"])
	peerStd, hasStd := num(p["peer_officer_std_per_day"])
	if hasMean && hasStd && peerStd != 0 {
		z := (float64(officerToday) - peerMean) / math.Max(peerStd, 0.1)
		if z >= IssuanceOfficerZ {
			score += 0.35
			f = append(f, Factor{"officer_velocity_outlier", "officer issuance velocity far above peers", 0.35})
		}
	}
	if h, ok := num(p["issued_hour_local"]); ok && (h < 6 || h >= 22) {
		score += 0.15
		f = append(f, Factor{"after_hours_issuance", "issued outside business hours", 0.15})
	}
	if truthy(p["sequence_gap"]) {
		score += 0.20
		f = append(f, Factor{"certificate_sequence_gap", "certificate number falls in a skipped sequence block", 0.20})
	}
	if truthy(p["registry_survey_mismatch"]) {
		score += 0.30
		f = append(f, Factor{"registry_survey_mismatch", "registry record's survey hash != physical survey plan", 0.30})
	}
	if b, ok := num(p["beneficiary_certificates_30d"]); ok && b >= IssuanceBeneficiaryBurstMin {
		score += 0.25
		f = append(f, Factor{"beneficiary_issuance_burst", "beneficiary received many certificates in 30d", 0.25})
	}
	value, _ := num(p["certificate_value_ngn"])
	approvals, hasApprovals := num(p["approvals"])
	if !hasApprovals {
		approvals = 1
	}
	if value >= HighValueSingleApprovalNgn && approvals < 2 {
		score += 0.20
		f = append(f, Factor{"high_value_single_approval", "high-value certificate approved by a single officer — four-eyes required", 0.20})
	}
	if len(history) == 0 && !hasMean {
		f = append(f, Factor{"history_unavailable", "no officer issuance baseline — velocity signal skipped", 0})
	}
	return mkresult(score, f)
}

// Channel — USSD / feature-phone channel fraud.
func Channel(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	simHours, hasSim := num(p["sim_change_hours"])
	if p["channel"] == "ussd" && hasSim && simHours < 24 {
		score += 0.40
		f = append(f, Factor{"ussd_after_sim_change", "USSD session <24h after SIM swap/change", 0.40})
	}
	amt, _ := num(p["amount_ngn"])
	if hasSim && simHours >= 24 && simHours < SimStepupWindowHours && amt >= SimStepupAmountMinNgn {
		score += 0.30
		f = append(f, Factor{"sim_age_high_value_stepup", "high-value transaction within the SIM-age step-up window", 0.30})
	}
	if hasSim && simHours < SimStepupWindowHours {
		cutoff := now.Add(-time.Duration(simHours * float64(time.Hour)))
		var postSwap float64
		for _, e := range history {
			t, err := time.Parse(time.RFC3339, e.CreatedAt)
			if err != nil || !t.Before(cutoff) {
				v, _ := num(e.Payload["amount_ngn"])
				postSwap += v
			}
		}
		if total := postSwap + amt; total >= PostSwapCumulativeMinNgn {
			score += 0.25
			f = append(f, Factor{"post_swap_cumulative_stepup", "cumulative amount moved within the SIM-age window", 0.25})
		}
	}
	if truthy(p["imei_is_new"]) && amt > 100_000 {
		score += 0.25
		f = append(f, Factor{"new_imei_high_value", "high-value transaction from an unrecognised handset", 0.25})
	}
	if truthy(p["alert_integrity_fail"]) {
		score += 0.35
		f = append(f, Factor{"bank_alert_integrity_fail", "SMS alert failed authenticity check — fake-alert pattern", 0.35})
	}
	if t, ok := num(p["phone_tenure_days"]); ok && t < 30 {
		score += 0.15
		f = append(f, Factor{"low_phone_tenure", "number tenure under 30d", 0.15})
	}
	return mkresult(score, f)
}

// GhostPayroll — ghost workers / benefit diversion.
func GhostPayroll(p Payload, history []HistoryEvent, _ time.Time) Result {
	f := []Factor{}
	score := 0.05
	rows := payloadOf(history)
	if account := strOf(p["bank_account_hash"]); account != "" {
		sharing := map[string]bool{}
		for _, r := range rows {
			if r["bank_account_hash"] == account && r["employee_id"] != p["employee_id"] {
				sharing[strOf(r["employee_id"])] = true
			}
		}
		if len(sharing) >= GhostSharedAccountMin-1 && len(sharing) > 0 {
			score += 0.40
			f = append(f, Factor{"shared_salary_account", "salary account shared with other 'employees'", 0.40})
		}
	}
	if nid := strOf(p["identity_hash"]); nid != "" {
		dupes := map[string]bool{}
		for _, r := range rows {
			if r["identity_hash"] == nid && r["employee_id"] != p["employee_id"] {
				dupes[strOf(r["employee_id"])] = true
			}
		}
		if len(dupes) > 0 {
			score += 0.45
			f = append(f, Factor{"duplicate_identity", "identity hash appears under other payroll ids", 0.45})
		}
	}
	if truthy(p["account_dormant_except_salary"]) {
		score += 0.15
		f = append(f, Factor{"salary_only_account", "account shows salary credits but no living-pattern spend", 0.15})
	}
	if truthy(p["deceased_registry_hit"]) {
		score += 0.65
		f = append(f, Factor{"deceased_registry_hit", "identity matched a death registry record", 0.65})
	}
	return mkresult(score, f)
}

// Subsidy — agricultural subsidy / phantom-farmer fraud.
func Subsidy(p Payload, history []HistoryEvent, _ time.Time) Result {
	f := []Factor{}
	score := 0.05
	hectares, _ := num(p["farm_hectares"])
	claim, _ := num(p["claim_ngn"])
	if hectares > 0 && claim/hectares > SubsidyMaxNgnPerHectare {
		score += 0.30
		f = append(f, Factor{"implausible_claim_ratio", "claim per hectare above plausibility ceiling", 0.30})
	}
	if truthy(p["farm_geocode_outside_lga"]) {
		score += 0.25
		f = append(f, Factor{"farm_outside_lga", "farm geolocation falls outside the registered LGA", 0.25})
	}
	rows := payloadOf(history)
	if nid := strOf(p["identity_hash"]); nid != "" {
		dupes := map[string]bool{}
		for _, r := range rows {
			if r["identity_hash"] == nid && r["claim_id"] != p["claim_id"] {
				dupes[strOf(r["claim_id"])] = true
			}
		}
		if len(dupes) > 0 {
			score += 0.35
			f = append(f, Factor{"duplicate_claimant", "identity appears on other claims", 0.35})
		}
	}
	if truthy(p["no_field_activity_evidence"]) {
		score += 0.20
		f = append(f, Factor{"no_field_activity", "no planting/input-purchase evidence for the claimed acreage", 0.20})
	}
	return mkresult(score, f)
}

// Behavioral — per-subject baseline anomaly via dependency-free z-scores.
func Behavioral(p Payload, history []HistoryEvent, _ time.Time) Result {
	f := []Factor{}
	score := 0.05
	metrics := []string{}
	for k, v := range p {
		if _, ok := num(v); ok {
			metrics = append(metrics, k)
		}
	}
	sort.Strings(metrics)
	if len(metrics) == 0 {
		f = append(f, Factor{"history_unavailable", "no numeric metrics in payload — behavioral scoring skipped", 0})
		return mkresult(score, f)
	}
	fired := 0
	anyBaseline := false
	for _, metric := range metrics {
		values := []float64{}
		for _, e := range history {
			if v, ok := num(e.Payload[metric]); ok {
				values = append(values, v)
			}
		}
		if len(values) >= BehavioralMinBaseline {
			anyBaseline = true
		} else {
			continue
		}
		var mean float64
		for _, v := range values {
			mean += v
		}
		mean /= float64(len(values))
		var variance float64
		for _, v := range values {
			variance += (v - mean) * (v - mean)
		}
		variance /= float64(len(values))
		std := math.Max(math.Sqrt(variance), math.Max(mean*0.01, 1e-9))
		current, _ := num(p[metric])
		z := math.Abs(current-mean) / std
		if z >= BehavioralZBlock {
			score += 0.35
			fired++
			f = append(f, Factor{"behavioral_outlier_block", "metric far outside subject baseline", 0.35})
		} else if z >= BehavioralZReview {
			score += 0.20
			fired++
			f = append(f, Factor{"behavioral_outlier_review", "metric outside subject baseline", 0.20})
		}
	}
	if fired == 0 && !anyBaseline {
		f = append(f, Factor{"history_unavailable", "fewer than the minimum baseline points per metric — behavioral scoring skipped", 0})
	}
	return mkresult(score, f)
}

// Detectors maps the canonical detector names to their implementations.
var Detectors = map[string]Detector{
	"app_scam":      AppScam,
	"mule":          Mule,
	"agent":         Agent,
	"loan_stacking": LoanStacking,
	"issuance":      Issuance,
	"channel":       Channel,
	"ghost_payroll": GhostPayroll,
	"subsidy":       Subsidy,
	"behavioral":    Behavioral,
	"bec":              Bec,
	"bust_out":         BustOut,
	"synthetic_identity": SyntheticIdentity,
	"procurement":      Procurement,
	"promo_abuse":      PromoAbuse,
	"tbml":             Tbml,
	"insurance_claim":  InsuranceClaim,
	"telco":            Telco,
	"tax_vat":          TaxVat,
	"romance_scam":     RomanceScam,
	"ad_fraud":         AdFraud,
	"card_atm":         CardAtm,
}

// ---------------------------------------------------------------------------
// Round 29 detectors — fraud-type coverage gap closure. Ports of
// services/python/fraud-signals/detectors.py sections 10-21; parity pinned
// by fixtures/detector_cases.json (score, verdict, factor codes).
// ---------------------------------------------------------------------------

// Bec — business email compromise / invoice redirection.
func Bec(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	if truthy(p["payee_account_changed_recently"]) {
		score += 0.35
		f = append(f, Factor{"beneficiary_account_changed", "beneficiary bank details changed on an existing counterparty", 0.35})
		if gap, ok := num(p["account_change_to_payment_hours"]); ok && gap < BecChangeToPayHours {
			score += 0.20
			f = append(f, Factor{"change_then_pay_window", "payment shortly after the account change", 0.20})
		}
	}
	if dist, ok := num(p["sender_domain_distance"]); ok && dist >= 1 && dist <= 2 {
		score += 0.30
		f = append(f, Factor{"lookalike_domain", "sender domain edit distance 1-2 from the known counterparty domain", 0.30})
	}
	if truthy(p["reply_to_differs"]) {
		score += 0.25
		f = append(f, Factor{"reply_to_mismatch", "Reply-To differs from the From domain", 0.25})
	}
	if truthy(p["urgency_language"]) {
		score += 0.10
		f = append(f, Factor{"urgency_pressure", "message pressures immediate/off-process payment", 0.10})
	}
	avg, hasAvg := num(p["invoice_avg_amount"])
	amount, _ := num(p["amount_ngn"])
	if hasAvg && avg != 0 && amount > 2*avg {
		score += 0.15
		f = append(f, Factor{"invoice_amount_outlier", "amount >2x this counterparty's invoice average", 0.15})
	}
	if truthy(p["invoice_ref_breaks_series"]) {
		score += 0.15
		f = append(f, Factor{"invoice_ref_breaks_series", "invoice reference breaks the counterparty's numbering series", 0.15})
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no prior invoice history for this counterparty — invoice-series signal skipped", 0})
	}
	return mkresult(score, f)
}

// BustOut — first-party credit bust-out (longitudinal).
func BustOut(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	snaps := 0
	for _, e := range history {
		if _, ok := num(e.Payload["utilization_pct"]); ok {
			snaps++
		}
	}
	util, hasUtil := num(p["utilization_pct"])
	tenure, hasTenure := num(p["tenure_months"])
	if hasUtil && util >= BustoutUtilizationPct && hasTenure && tenure <= 24 {
		score += 0.30
		f = append(f, Factor{"maxed_early_tenure", "utilization maxed at early tenure", 0.30})
	}
	if slope, ok := num(p["utilization_slope_3m"]); ok && slope >= BustoutUtilSlope3m {
		score += 0.25
		f = append(f, Factor{"utilization_ramp", "utilization climbing fast over 3m", 0.25})
	}
	if inq, ok := num(p["new_credit_inquiries_90d"]); ok && inq >= BustoutInquiries90d {
		score += 0.20
		f = append(f, Factor{"credit_inquiry_burst", "credit inquiries burst in 90d", 0.20})
	}
	if truthy(p["on_time_streak_broken"]) && snaps >= 12 {
		score += 0.20
		f = append(f, Factor{"payment_streak_broken", "first missed payment after a long clean streak", 0.20})
	}
	if mp, ok := num(p["min_payment_only_streak"]); ok && mp >= 3 {
		score += 0.15
		f = append(f, Factor{"minimum_payment_only", "minimum-only payments 3+ consecutive months", 0.15})
	}
	if ratio, ok := num(p["outstanding_vs_annual_income"]); ok && ratio >= 2.0 {
		score += 0.15
		f = append(f, Factor{"exposure_vs_income", "outstanding >=2x annual income", 0.15})
	}
	if truthy(p["cash_advance_spike"]) {
		score += 0.10
		f = append(f, Factor{"cash_advance_spike", "cash advances spiked", 0.10})
	}
	if snaps < BustoutMinSnapshots {
		f = append(f, Factor{"history_unavailable", "fewer than the minimum monthly credit snapshots", 0})
	}
	return mkresult(score, f)
}

// SyntheticIdentity — fabricated-identity credit abuse.
func SyntheticIdentity(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	creditAge, hasCredit := num(p["credit_file_age_days"])
	idAge, hasID := num(p["id_issue_days"])
	if hasCredit && hasID && creditAge < 365 && idAge < 365 {
		score += 0.25
		f = append(f, Factor{"all_attributes_fresh", "ID and credit file both <1y old", 0.25})
	}
	if piggy, ok := num(p["piggyback_accounts"]); ok && piggy >= 2 {
		score += 0.30
		f = append(f, Factor{"piggybacking", "authorized-user on unrelated accounts", 0.30})
	}
	if vel, ok := num(p["credit_velocity_first_year"]); ok && vel >= SynthCreditVelocityFirstYear {
		score += 0.20
		f = append(f, Factor{"first_year_credit_velocity", "many tradelines in the file's first year", 0.20})
	}
	if addr, ok := num(p["address_count_24m"]); ok && addr >= 4 {
		score += 0.15
		f = append(f, Factor{"address_hopping", "many addresses in 24m", 0.15})
	}
	if phone, ok := num(p["phone_tenure_days"]); ok && phone < 180 {
		score += 0.10
		f = append(f, Factor{"young_phone", "phone tenure <180d", 0.10})
	}
	if truthy(p["no_digital_footprint"]) {
		score += 0.15
		f = append(f, Factor{"no_digital_footprint", "no utility, payroll, or device history anywhere", 0.15})
	}
	if anomaly, ok := num(p["identity_embedder_anomaly"]); ok && anomaly >= 0.7 {
		score += 0.25
		f = append(f, Factor{"identity_embedding_anomaly", "identity-embedder anomaly high", 0.25})
	}
	if truthy(p["id_issue_before_birth"]) {
		score += 0.65
		f = append(f, Factor{"impossible_document_dates", "identity document issued before the holder's date of birth", 0.65})
	}
	return mkresult(score, f)
}

// Procurement — ghost vendors, bid rotation, split purchases.
func Procurement(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	if truthy(p["vendor_bank_matches_employee"]) {
		score += 0.65
		f = append(f, Factor{"ghost_vendor", "vendor's bank account matches an employee's", 0.65})
	}
	vage, hasVage := num(p["vendor_age_days"])
	value, _ := num(p["contract_value_ngn"])
	if hasVage && vage < 90 && value >= 1_000_000 {
		score += 0.25
		f = append(f, Factor{"young_vendor_big_contract", "young vendor, large contract", 0.25})
	}
	if truthy(p["single_bid_contract"]) {
		score += 0.20
		f = append(f, Factor{"single_bid", "competitive-tender contract awarded on a single bid", 0.20})
	}
	if rot, ok := num(p["bid_rotation_index"]); ok && rot >= 0.6 {
		score += 0.30
		f = append(f, Factor{"bid_rotation", "vendors alternate wins in order", 0.30})
	}
	if dev, ok := num(p["invoice_vs_peer_median_pct"]); ok && dev >= 30 {
		score += 0.20
		f = append(f, Factor{"price_inflation", "invoice above peer median", 0.20})
	}
	threshold, hasTh := num(p["approval_threshold_ngn"])
	if hasTh && threshold != 0 {
		trimmed := 0
		for _, e := range windowDays(history, 30, now) {
			if a, ok := num(e.Payload["amount_ngn"]); ok && a >= 0.8*threshold && a < threshold {
				trimmed++
			}
		}
		if value >= 0.8*threshold && value < threshold {
			trimmed++
		}
		if trimmed >= ProcurementSplitMin {
			score += 0.30
			f = append(f, Factor{"split_purchase", "purchases trimmed under the approval threshold", 0.30})
		}
	}
	if conc, ok := num(p["officer_vendor_repeat_concentration"]); ok && conc >= 0.8 {
		score += 0.15
		f = append(f, Factor{"officer_vendor_capture", "officer's spend concentrated on one vendor", 0.15})
	}
	if len(history) == 0 && !hasTh {
		f = append(f, Factor{"history_unavailable", "no procurement history / approval threshold — split-purchase signal skipped", 0})
	}
	return mkresult(score, f)
}

// PromoAbuse — referral/promo/bonus farming rings.
func PromoAbuse(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	promo := strOf(p["promo_id"])
	redemptions := []Payload{}
	for _, e := range history {
		if promo == "" || strOf(e.Payload["promo_id"]) == promo {
			redemptions = append(redemptions, e.Payload)
		}
	}
	me := strOf(p["account_id"])
	dev := strOf(p["device_hash"])
	if dev != "" {
		devAccounts := map[string]bool{}
		for _, r := range redemptions {
			if strOf(r["device_hash"]) == dev && strOf(r["account_id"]) != me {
				devAccounts[strOf(r["account_id"])] = true
			}
		}
		if len(devAccounts) >= PromoDeviceRedemptions-1 {
			score += 0.35
			f = append(f, Factor{"device_farm", "device already redeemed this promo for other accounts", 0.35})
		}
	}
	inst := strOf(p["instrument_hash"])
	if inst != "" {
		instAccounts := map[string]bool{}
		for _, r := range redemptions {
			if strOf(r["instrument_hash"]) == inst && strOf(r["account_id"]) != me {
				instAccounts[strOf(r["account_id"])] = true
			}
		}
		if len(instAccounts) >= PromoDeviceRedemptions-1 {
			score += 0.30
			f = append(f, Factor{"instrument_farm", "funding instrument shared with other redeemers", 0.30})
		}
	}
	if ageH, ok := num(p["account_age_hours"]); ok && ageH < 24 {
		score += 0.20
		f = append(f, Factor{"brand_new_account", "account opened <24h before redeeming", 0.20})
	}
	mine24h := 0
	for _, e := range windowDays(history, 1, now) {
		if strOf(e.Payload["account_id"]) == me {
			mine24h++
		}
	}
	if mine24h >= 5 {
		score += 0.20
		f = append(f, Factor{"redeem_velocity", "many redemptions by this account in 24h", 0.20})
	}
	if truthy(p["referral_cycle"]) {
		score += 0.30
		f = append(f, Factor{"referral_cycle", "referral chain cycles back", 0.30})
	}
	if truthy(p["no_organic_activity"]) {
		score += 0.15
		f = append(f, Factor{"no_organic_activity", "account has never transacted outside promo redemptions", 0.15})
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no promo redemption history — ring signals skipped", 0})
	}
	return mkresult(score, f)
}

// Tbml — trade-based money laundering.
func Tbml(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	if dev, ok := num(p["invoice_vs_benchmark_pct"]); ok && math.Abs(dev) >= TbmlBenchmarkDeviationPct {
		score += 0.35
		f = append(f, Factor{"invoice_price_deviation", "invoice deviates from the commodity benchmark", 0.35})
	}
	if truthy(p["goods_value_mismatch"]) {
		score += 0.25
		f = append(f, Factor{"goods_value_mismatch", "declared goods inconsistent with shipment capacity/manifest", 0.25})
	}
	if truthy(p["payment_goods_route_mismatch"]) {
		score += 0.30
		f = append(f, Factor{"third_country_payment", "payment routed through a third country with no role in the trade", 0.30})
	}
	if truthy(p["circular_trade"]) {
		score += 0.30
		f = append(f, Factor{"circular_trade", "goods return to the origin country through the trade chain", 0.30})
	}
	if truthy(p["high_risk_corridor"]) {
		score += 0.20
		f = append(f, Factor{"high_risk_corridor", "corridor on the high-risk jurisdiction list", 0.20})
	}
	if age, ok := num(p["counterparty_age_days"]); ok && age < 180 {
		score += 0.15
		f = append(f, Factor{"young_counterparty", "trade counterparty registered recently", 0.15})
	}
	if resale, ok := num(p["rapid_resale_days"]); ok && resale < 30 {
		score += 0.20
		f = append(f, Factor{"rapid_resale", "goods resold quickly — value transfer, not commerce", 0.20})
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no prior trade history for this pair", 0})
	}
	return mkresult(score, f)
}

// InsuranceClaim — staged/inflated claims, provider collusion.
func InsuranceClaim(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	claims := payloadOf(windowDays(history, 365, now))
	me := strOf(p["claimant_id"])
	mine := 0
	for _, c := range claims {
		if strOf(c["claimant_id"]) == me {
			mine++
		}
	}
	if mine >= 3 {
		score += 0.25
		f = append(f, Factor{"repeat_claimant", "repeat claimant in 12m", 0.25})
	}
	if age, ok := num(p["policy_age_days"]); ok && age < 30 {
		score += 0.25
		f = append(f, Factor{"young_policy_claim", "claim filed shortly after policy inception", 0.25})
	}
	if cov, ok := num(p["claim_vs_coverage_pct"]); ok && cov >= 90 {
		score += 0.15
		f = append(f, Factor{"max_coverage_claim", "claim near the coverage limit", 0.15})
	}
	prov := strOf(p["provider_id"])
	if prov != "" {
		provClaimants := map[string]bool{}
		for _, c := range claims {
			if strOf(c["provider_id"]) == prov && strOf(c["claimant_id"]) != me {
				provClaimants[strOf(c["claimant_id"])] = true
			}
		}
		if len(provClaimants) >= InsuranceProviderFanout {
			score += 0.30
			f = append(f, Factor{"provider_collusion_fanout", "provider appears on claims from many other claimants", 0.30})
		}
	}
	loc, day := strOf(p["location"]), strOf(p["incident_date"])
	if loc != "" && day != "" {
		clustered := map[string]bool{}
		for _, c := range claims {
			if strOf(c["location"]) == loc && strOf(c["incident_date"]) == day && strOf(c["claimant_id"]) != me {
				clustered[strOf(c["claimant_id"])] = true
			}
		}
		if len(clustered) >= 2 {
			score += 0.35
			f = append(f, Factor{"staged_accident_cluster", "other claimants report an incident at the same place and date", 0.35})
		}
	}
	if delay, ok := num(p["documentation_delay_days"]); ok && delay >= 60 {
		score += 0.10
		f = append(f, Factor{"late_documentation", "supporting documents arrived late", 0.10})
	}
	if upcode, ok := num(p["upcoding_index"]); ok && upcode >= 0.7 {
		score += 0.25
		f = append(f, Factor{"upcoding", "procedure-mix anomaly vs specialty baseline", 0.25})
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no claims history — cluster/collusion signals skipped", 0})
	}
	return mkresult(score, f)
}

// Telco — subscription fraud, IRSF/SIM-box, Wangiri.
func Telco(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	if truthy(p["kyc_mismatch"]) {
		score += 0.30
		f = append(f, Factor{"sim_registration_mismatch", "SIM registration identity does not match the subscriber", 0.30})
	}
	if truthy(p["no_payment_history"]) && truthy(p["immediate_premium_usage"]) {
		score += 0.30
		f = append(f, Factor{"no_history_premium_usage", "new line with no payment history immediately running premium usage", 0.30})
	}
	calls := []Payload{}
	for _, e := range windowDays(history, 1, now) {
		if strOf(e.Payload["type"]) == "call" {
			calls = append(calls, e.Payload)
		}
	}
	intlPremium := 0
	for _, c := range calls {
		if strOf(c["destination_tier"]) == "intl_premium" {
			intlPremium++
		}
	}
	if intlPremium >= TelcoIrsfCalls24h {
		score += 0.35
		f = append(f, Factor{"irsf_premium_burst", "international premium-rate call burst in 24h", 0.35})
	}
	if conc, ok := num(p["concurrent_calls"]); ok && conc >= 8 {
		score += 0.25
		f = append(f, Factor{"concurrent_call_farm", "concurrent calls beyond handset capability", 0.25})
	}
	imeis := map[string]bool{}
	for _, e := range windowDays(history, 7, now) {
		if imei := strOf(e.Payload["imei"]); imei != "" {
			imeis[imei] = true
		}
	}
	if len(imeis) >= 3 {
		score += 0.20
		f = append(f, Factor{"imei_churn", "line used from many handsets in 7d", 0.20})
	}
	durations := []float64{}
	for _, c := range calls {
		if d, ok := num(c["duration_s"]); ok {
			durations = append(durations, d)
		}
	}
	if len(durations) > 0 {
		short := 0
		for _, d := range durations {
			if d < 5 {
				short++
			}
		}
		shortRatio := float64(short) / float64(len(durations))
		if cb, ok := num(p["callback_conversion"]); ok && shortRatio >= TelcoWangiriShortRatio && cb >= 0.3 {
			score += 0.30
			f = append(f, Factor{"wangiri_pattern", "sub-5s calls with callback conversion (one-ring scam)", 0.30})
		}
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no call/usage history — IRSF/Wangiri signals skipped", 0})
	}
	return mkresult(score, f)
}

// TaxVat — missing-trader & carousel VAT fraud.
func TaxVat(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	age, hasAge := num(p["entity_age_days"])
	turnover, _ := num(p["period_turnover_ngn"])
	if hasAge && age < 180 && turnover >= VatCarouselTurnoverNgn {
		score += 0.35
		f = append(f, Factor{"new_entity_high_turnover", "young entity with high period turnover", 0.35})
	}
	if zr, ok := num(p["zero_rated_share"]); ok && zr >= 0.8 {
		score += 0.20
		f = append(f, Factor{"zero_rated_dominance", "zero-rated sales dominate", 0.20})
	}
	if gap, ok := num(p["input_output_mismatch_pct"]); ok && gap >= 40 {
		score += 0.30
		f = append(f, Factor{"input_output_gap", "input-VAT claims exceed declared sales", 0.30})
	}
	if truthy(p["supplier_chain_gap"]) {
		score += 0.30
		f = append(f, Factor{"non_filer_in_chain", "a supplier in the chain is itself a non-filer", 0.30})
	}
	if phoenix, ok := num(p["directors_shared_with_defunct"]); ok && phoenix >= 2 {
		score += 0.25
		f = append(f, Factor{"phoenix_directors", "directors shared with defunct entities", 0.25})
	}
	if refunds, ok := num(p["refund_claim_velocity"]); ok && refunds >= 3 {
		score += 0.15
		f = append(f, Factor{"refund_velocity", "consecutive refund-claim periods", 0.15})
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no filing history — chain signals skipped", 0})
	}
	return mkresult(score, f)
}

// RomanceScam — romance/pig-butchering payment patterns (behavioural only).
func RomanceScam(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	sent := []float64{}
	for _, e := range history {
		if strOf(e.Payload["direction"]) == "out" && strOf(e.Payload["counterparty"]) == strOf(p["counterparty"]) {
			amt, _ := num(e.Payload["amount_ngn"])
			sent = append(sent, amt)
		}
	}
	total := 0.0
	monotonic := true
	for i, a := range sent {
		total += a
		if i > 0 && a < sent[i-1] {
			monotonic = false
		}
	}
	if len(sent) >= RomanceMinTransfers && total >= 500_000 && monotonic {
		score += 0.30
		f = append(f, Factor{"escalating_remittances", "monotonically increasing transfers to one counterparty", 0.30})
	}
	if relAge, ok := num(p["relationship_age_days"]); ok && relAge < 90 && total >= 1_000_000 {
		score += 0.25
		f = append(f, Factor{"young_relationship_large_sum", "large sum sent within 90d of first contact", 0.25})
	}
	if truthy(p["counterparty_never_met"]) {
		score += 0.15
		f = append(f, Factor{"never_met_counterparty", "no shared-geo or co-presence evidence with the counterparty", 0.15})
	}
	if truthy(p["crypto_offramp_destination"]) {
		score += 0.30
		f = append(f, Factor{"crypto_offramp", "funds terminate at a crypto on/off-ramp", 0.30})
	}
	if truthy(p["victim_draws_on_credit"]) {
		score += 0.20
		f = append(f, Factor{"credit_funded_remittances", "transfers funded by newly drawn credit", 0.20})
	}
	if muleScore, ok := num(p["counterparty_mule_score"]); ok && muleScore >= ReviewMin {
		score += 0.25
		f = append(f, Factor{"counterparty_mule_like", "counterparty mule score elevated", 0.25})
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no transfer history to this counterparty", 0})
	}
	return mkresult(score, f)
}

// AdFraud — click/install fraud, SDK spoofing.
func AdFraud(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	clicks := payloadOf(windowDays(history, 1, now))
	ctits := []float64{}
	for _, c := range clicks {
		if v, ok := num(c["click_to_install_s"]); ok {
			ctits = append(ctits, v)
		}
	}
	if len(ctits) >= AdMinCtitSamples {
		sort.Float64s(ctits)
		var median float64
		mid := len(ctits) / 2
		if len(ctits)%2 == 1 {
			median = ctits[mid]
		} else {
			median = (ctits[mid-1] + ctits[mid]) / 2
		}
		if median < AdCtitMedianSeconds {
			score += 0.35
			f = append(f, Factor{"ctit_too_fast", "median click-to-install too fast — bots", 0.35})
		}
	}
	dev := strOf(p["device_hash"])
	if dev != "" {
		devClicks := 0
		for _, c := range clicks {
			if strOf(c["device_hash"]) == dev {
				devClicks++
			}
		}
		if devClicks >= 20 {
			score += 0.25
			f = append(f, Factor{"device_click_flood", "many clicks from one device in 24h", 0.25})
		}
	}
	if truthy(p["device_fingerprint_inconsistent"]) {
		score += 0.30
		f = append(f, Factor{"sdk_spoof", "device fingerprint internally inconsistent", 0.30})
	}
	if truthy(p["emulator_signature"]) {
		score += 0.30
		f = append(f, Factor{"emulator", "emulator instrumentation signature present", 0.30})
	}
	if truthy(p["ip_datacenter"]) {
		score += 0.20
		f = append(f, Factor{"datacenter_ip", "click originates from a datacenter ASN", 0.20})
	}
	rate, hasRate := num(p["install_to_action_rate"])
	installs, hasInstalls := num(p["install_count"])
	if hasRate && hasInstalls && installs >= 100 && rate < 0.01 {
		score += 0.25
		f = append(f, Factor{"empty_conversions", "installs without post-install behaviour", 0.25})
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no click history — CTIT/velocity signals skipped", 0})
	}
	return mkresult(score, f)
}

// CardAtm — card-present / ATM / cheque-kiting fraud.
func CardAtm(p Payload, history []HistoryEvent, now time.Time) Result {
	f := []Factor{}
	score := 0.05
	if speed, ok := num(p["speed_kmh_since_last"]); ok && speed >= CardImpossibleSpeedKmh {
		score += 0.45
		f = append(f, Factor{"impossible_travel", "implied speed since the last card event is physically impossible", 0.45})
	}
	small := 0
	for _, e := range windowDays(history, 1, now) {
		if a, ok := num(e.Payload["amount_ngn"]); ok && a > 0 && a <= 5_000 {
			small++
		}
	}
	if small >= 4 {
		score += 0.35
		f = append(f, Factor{"card_testing", "micro-amount authorizations in 24h — card testing", 0.35})
	}
	if reports, ok := num(p["atm_fraud_reports_7d"]); ok && reports >= 3 {
		score += 0.30
		f = append(f, Factor{"skimming_cluster_atm", "fraud reports from other cards after using this ATM", 0.30})
	}
	if pinGap, ok := num(p["pin_change_then_withdrawal_hours"]); ok && pinGap < 2 {
		score += 0.25
		f = append(f, Factor{"pin_change_cashout", "withdrawal shortly after a PIN change", 0.25})
	}
	if truthy(p["fallback_chip_to_magstripe"]) {
		score += 0.15
		f = append(f, Factor{"magstripe_fallback", "chip-capable card fell back to magstripe", 0.15})
	}
	kiteGap, hasKite := num(p["deposit_withdraw_gap_hours"])
	if hasKite && kiteGap < 24 && truthy(p["deposit_unverified"]) {
		score += 0.30
		f = append(f, Factor{"cheque_kiting", "withdrawal against an unverified deposit within 24h", 0.30})
	}
	if len(history) == 0 {
		f = append(f, Factor{"history_unavailable", "no card history — velocity signals skipped", 0})
	}
	return mkresult(score, f)
}

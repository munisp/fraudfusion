//! Fraud signal detectors — Rust port.
//!
//! Line-for-line port of `services/python/fraud-signals/detectors.py`. All
//! four language ports (Python, TypeScript, Go, Rust) are pinned to the same
//! parity contract:
//! `services/python/fraud-signals/fixtures/detector_cases.json`.
//! Any threshold change must land in all ports and regenerate the fixture.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value};
use std::collections::HashSet;

pub const BLOCK_MIN: f64 = 0.70;
pub const REVIEW_MIN: f64 = 0.35;

pub const STRUCTURING_BELOW_NGN: f64 = 50_000.0;
pub const AGENT_VELOCITY_SPIKE: f64 = 3.0;
pub const LOAN_STACKING_LENDERS: usize = 3;
pub const LOAN_STACKING_WINDOW_DAYS: i64 = 14;
pub const MULE_PASS_THROUGH_MIN: f64 = 0.85;
pub const MULE_FAN_IN_MIN: usize = 5;
pub const GHOST_SHARED_ACCOUNT_MIN: usize = 2;
pub const ISSUANCE_OFFICER_Z: f64 = 3.0;
pub const SUBSIDY_MAX_NGN_PER_HECTARE: f64 = 150_000.0;
pub const MULE_HIGH_RISK_FAN_IN_MIN: usize = 3;
pub const ISSUANCE_BENEFICIARY_BURST_MIN: f64 = 3.0;
pub const HIGH_VALUE_SINGLE_APPROVAL_NGN: f64 = 10_000_000.0;
pub const SIM_STEPUP_WINDOW_HOURS: f64 = 168.0;
pub const SIM_STEPUP_AMOUNT_MIN_NGN: f64 = 100_000.0;
pub const POST_SWAP_CUMULATIVE_MIN_NGN: f64 = 250_000.0;
pub const BEHAVIORAL_Z_REVIEW: f64 = 3.0;
pub const BEHAVIORAL_Z_BLOCK: f64 = 4.5;
pub const BEHAVIORAL_MIN_BASELINE: usize = 10;
pub const BEC_CHANGE_TO_PAY_HOURS: f64 = 72.0;
pub const BUSTOUT_UTILIZATION_PCT: f64 = 95.0;
pub const BUSTOUT_UTIL_SLOPE_3M: f64 = 20.0;
pub const BUSTOUT_INQUIRIES_90D: f64 = 4.0;
pub const BUSTOUT_MIN_SNAPSHOTS: usize = 6;
pub const SYNTH_CREDIT_VELOCITY_FIRST_YEAR: f64 = 6.0;
pub const PROCUREMENT_SPLIT_MIN: usize = 3;
pub const PROMO_DEVICE_REDEMPTIONS: usize = 3;
pub const TBML_BENCHMARK_DEVIATION_PCT: f64 = 25.0;
pub const INSURANCE_PROVIDER_FANOUT: usize = 5;
pub const TELCO_IRSF_CALLS_24H: usize = 50;
pub const TELCO_WANGIRI_SHORT_RATIO: f64 = 0.9;
pub const VAT_CAROUSEL_TURNOVER_NGN: f64 = 50_000_000.0;
pub const ROMANCE_MIN_TRANSFERS: usize = 4;
pub const AD_CTIT_MEDIAN_SECONDS: f64 = 5.0;
pub const AD_MIN_CTIT_SAMPLES: usize = 10;
pub const CARD_IMPOSSIBLE_SPEED_KMH: f64 = 900.0;

pub type Payload = Map<String, Value>;

#[derive(Debug, Clone, serde::Deserialize)]
pub struct HistoryEvent {
    pub payload: Payload,
    pub created_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Factor {
    pub code: String,
    pub detail: String,
    pub weight: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DetectorResult {
    pub score: f64,
    pub verdict: String,
    pub factors: Vec<Factor>,
}

fn verdict_of(score: f64) -> String {
    if score >= BLOCK_MIN {
        "block".into()
    } else if score >= REVIEW_MIN {
        "review".into()
    } else {
        "clear".into()
    }
}

fn cap1(score: f64) -> f64 {
    (score.min(1.0) * 1000.0).round() / 1000.0
}

fn mkresult(score: f64, factors: Vec<Factor>) -> DetectorResult {
    let s = cap1(score);
    DetectorResult { score: s, verdict: verdict_of(s), factors }
}

fn num(v: Option<&Value>) -> Option<f64> {
    v.and_then(|v| v.as_f64())
}

fn truthy(v: Option<&Value>) -> bool {
    v.and_then(|v| v.as_bool()).unwrap_or(false)
}

fn s(v: Option<&Value>) -> &str {
    v.and_then(|v| v.as_str()).unwrap_or("")
}

fn window_days(events: &[HistoryEvent], days: i64, now: DateTime<Utc>) -> Vec<&HistoryEvent> {
    let cutoff = now - Duration::days(days);
    events
        .iter()
        .filter(|e| match DateTime::parse_from_rfc3339(&e.created_at) {
            Ok(t) => t.with_timezone(&Utc) >= cutoff,
            Err(_) => true, // unparseable timestamps are kept, like the Python port
        })
        .collect()
}

fn factor(code: &str, detail: &str, weight: f64) -> Factor {
    Factor { code: code.into(), detail: detail.into(), weight }
}

/// 1. Authorized-push-payment / social-engineering scam.
pub fn app_scam(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    if truthy(p.get("payee_is_new")) {
        score += 0.20;
        f.push(factor("new_payee", "first-ever transfer to this payee", 0.20));
    }
    if let Some(h) = num(p.get("payee_age_hours")) {
        if h < 1.0 {
            score += 0.15;
            f.push(factor("payee_just_added", "payee added <1h before transfer", 0.15));
        }
    }
    let avg = num(p.get("customer_avg_amount"));
    let amount = num(p.get("amount_ngn")).unwrap_or(0.0);
    if let Some(a) = avg {
        if a != 0.0 && amount > 8.0 * a {
            score += 0.20;
            f.push(factor("amount_outlier", "amount >8x customer average", 0.20));
        }
    }
    if let Some(sec) = num(p.get("session_seconds")) {
        if sec < 45.0 {
            score += 0.15;
            f.push(factor("rushed_session", "transfer completed in <45s — coercion pattern", 0.15));
        }
    }
    if truthy(p.get("device_is_new")) {
        score += 0.10;
        f.push(factor("new_device", "unrecognised device", 0.10));
    }
    if let Some(m) = num(p.get("payee_mule_score")) {
        if m >= REVIEW_MIN {
            score += 0.25;
            f.push(factor("payee_mule_like", "payee mule score elevated", 0.25));
        }
    }
    if history.is_empty() && avg.is_none() {
        f.push(factor("history_unavailable",
                      "no spending history supplied — amount-outlier signal skipped", 0.0));
    }
    mkresult(score, f)
}

/// 2. Money-mule account behaviour.
pub fn mule(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let txs = window_days(history, 7, now);
    let mut in_sum = 0.0;
    let mut out_sum = 0.0;
    let mut senders: HashSet<&str> = HashSet::new();
    let mut risky: HashSet<&str> = HashSet::new();
    for e in &txs {
        let t = &e.payload;
        let amt = num(t.get("amount_ngn")).unwrap_or(0.0);
        match s(t.get("direction")) {
            "in" => {
                in_sum += amt;
                let cp = s(t.get("counterparty"));
                if !cp.is_empty() {
                    senders.insert(cp);
                    if num(t.get("counterparty_risk")).unwrap_or(0.0) >= REVIEW_MIN {
                        risky.insert(cp);
                    }
                }
            }
            "out" => out_sum += amt,
            _ => {}
        }
    }
    if in_sum > 0.0 && out_sum / in_sum >= MULE_PASS_THROUGH_MIN {
        score += 0.35;
        f.push(factor("pass_through", "most inbound funds forwarded within the window", 0.35));
    }
    if senders.len() >= MULE_FAN_IN_MIN {
        score += 0.25;
        f.push(factor("fan_in", "many distinct senders in 7d", 0.25));
    }
    if risky.len() >= MULE_HIGH_RISK_FAN_IN_MIN {
        score += 0.30;
        f.push(factor("high_risk_fan_in",
                      "distinct senders with elevated own-risk scores", 0.30));
    }
    if let Some(d) = num(p.get("dormant_days_before")) {
        if d >= 90.0 && !txs.is_empty() {
            score += 0.20;
            f.push(factor("dormancy_burst", "long dormancy then sudden activity", 0.20));
        }
    }
    if let Some(n) = num(p.get("shared_device_accounts")) {
        if n >= 3.0 {
            score += 0.20;
            f.push(factor("shared_device_cluster", "device shared with several accounts", 0.20));
        }
    }
    if txs.is_empty() {
        f.push(factor("history_unavailable",
                      "no recent transfer events — behavioural signals skipped", 0.0));
    }
    mkresult(score, f)
}

/// 3. Agent-banking / mobile-money agent fraud.
pub fn agent(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let txs = window_days(history, 1, now);
    let baseline = num(p.get("baseline_tx_per_day")).unwrap_or(0.0);
    if baseline > 0.0 && (txs.len() as f64) > AGENT_VELOCITY_SPIKE * baseline {
        score += 0.25;
        f.push(factor("velocity_spike", "transaction count far above baseline", 0.25));
    }
    let near = txs
        .iter()
        .filter(|e| {
            let t = &e.payload;
            s(t.get("type")) == "cash_out"
                && matches!(num(t.get("amount_ngn")),
                    Some(a) if a >= STRUCTURING_BELOW_NGN * 0.9 && a < STRUCTURING_BELOW_NGN)
        })
        .count();
    if near >= 3 {
        score += 0.35;
        f.push(factor("structuring",
                      "cash-outs clustered just below the reporting threshold", 0.35));
    }
    if let Some(d) = num(p.get("distance_from_registered_km")) {
        if d > 5.0 {
            score += 0.20;
            f.push(factor("off_location", "operating far from registered location", 0.20));
        }
    }
    if let Some(m) = num(p.get("float_mismatch_ngn")) {
        if m.abs() > 100_000.0 {
            score += 0.25;
            f.push(factor("float_diversion", "float/ledger mismatch", 0.25));
        }
    }
    if txs.is_empty() && baseline == 0.0 {
        f.push(factor("history_unavailable",
                      "no agent activity history — velocity/structuring skipped", 0.0));
    }
    mkresult(score, f)
}

/// 4. Cross-lender loan stacking / bust-out.
pub fn loan_stacking(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let apps = window_days(history, LOAN_STACKING_WINDOW_DAYS, now);
    let mut lenders: HashSet<&str> = HashSet::new();
    for e in &apps {
        let l = s(e.payload.get("lender_id"));
        if !l.is_empty() {
            lenders.insert(l);
        }
    }
    if lenders.len() >= LOAN_STACKING_LENDERS {
        score += 0.40;
        f.push(factor("multi_lender_stack", "applications at many lenders in the window", 0.40));
    }
    if truthy(p.get("first_payment_default")) {
        score += 0.35;
        f.push(factor("first_payment_default",
                      "prior loan defaulted on first payment (bust-out signal)", 0.35));
    }
    if truthy(p.get("thin_file")) {
        score += 0.10;
        f.push(factor("thin_file", "no credit history — synthetic-identity risk", 0.10));
    }
    if let Some(d) = num(p.get("document_authenticity_score")) {
        if d >= 50.0 {
            score += 0.25;
            f.push(factor("forged_income_docs",
                          "document engine authenticity score elevated (forgery suspected)", 0.25));
        }
    }
    mkresult(score, f)
}

/// 5. Insider-issued GENUINE documents (registry issuance anomaly).
pub fn issuance(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let officer_today = window_days(history, 1, now).len() as f64;
    let peer_mean = num(p.get("peer_officer_mean_per_day"));
    let peer_std = num(p.get("peer_officer_std_per_day"));
    if let (Some(mean), Some(std)) = (peer_mean, peer_std) {
        if std != 0.0 {
            let z = (officer_today - mean) / std.max(0.1);
            if z >= ISSUANCE_OFFICER_Z {
                score += 0.35;
                f.push(factor("officer_velocity_outlier",
                              "officer issuance velocity far above peers", 0.35));
            }
        }
    }
    if let Some(h) = num(p.get("issued_hour_local")) {
        if h < 6.0 || h >= 22.0 {
            score += 0.15;
            f.push(factor("after_hours_issuance", "issued outside business hours", 0.15));
        }
    }
    if truthy(p.get("sequence_gap")) {
        score += 0.20;
        f.push(factor("certificate_sequence_gap",
                      "certificate number falls in a skipped sequence block", 0.20));
    }
    if truthy(p.get("registry_survey_mismatch")) {
        score += 0.30;
        f.push(factor("registry_survey_mismatch",
                      "registry record's survey hash != physical survey plan", 0.30));
    }
    if let Some(b) = num(p.get("beneficiary_certificates_30d")) {
        if b >= ISSUANCE_BENEFICIARY_BURST_MIN {
            score += 0.25;
            f.push(factor("beneficiary_issuance_burst",
                          "beneficiary received many certificates in 30d", 0.25));
        }
    }
    let value = num(p.get("certificate_value_ngn")).unwrap_or(0.0);
    let approvals = num(p.get("approvals")).unwrap_or(1.0);
    if value >= HIGH_VALUE_SINGLE_APPROVAL_NGN && approvals < 2.0 {
        score += 0.20;
        f.push(factor("high_value_single_approval",
                      "high-value certificate approved by a single officer — four-eyes required", 0.20));
    }
    if history.is_empty() && peer_mean.is_none() {
        f.push(factor("history_unavailable",
                      "no officer issuance baseline — velocity signal skipped", 0.0));
    }
    mkresult(score, f)
}

/// 6. USSD / feature-phone channel fraud.
pub fn channel(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let sim_hours = num(p.get("sim_change_hours"));
    if s(p.get("channel")) == "ussd" {
        if let Some(h) = sim_hours {
            if h < 24.0 {
                score += 0.40;
                f.push(factor("ussd_after_sim_change",
                              "USSD session <24h after SIM swap/change", 0.40));
            }
        }
    }
    let channel_amount = num(p.get("amount_ngn")).unwrap_or(0.0);
    if let Some(h) = sim_hours {
        if h >= 24.0 && h < SIM_STEPUP_WINDOW_HOURS && channel_amount >= SIM_STEPUP_AMOUNT_MIN_NGN {
            score += 0.30;
            f.push(factor("sim_age_high_value_stepup",
                          "high-value transaction within the SIM-age step-up window", 0.30));
        }
    }
    if let Some(h) = sim_hours {
        if h < SIM_STEPUP_WINDOW_HOURS {
            let cutoff = now - Duration::minutes((h * 60.0) as i64);
            let post_swap: f64 = history
                .iter()
                .filter(|e| match DateTime::parse_from_rfc3339(&e.created_at) {
                    Ok(t) => t.with_timezone(&Utc) >= cutoff,
                    Err(_) => true,
                })
                .map(|e| num(e.payload.get("amount_ngn")).unwrap_or(0.0))
                .sum();
            let total = post_swap + channel_amount;
            if total >= POST_SWAP_CUMULATIVE_MIN_NGN {
                score += 0.25;
                f.push(factor("post_swap_cumulative_stepup",
                              "cumulative amount moved within the SIM-age window", 0.25));
            }
        }
    }
    if truthy(p.get("imei_is_new")) && channel_amount > 100_000.0 {
        score += 0.25;
        f.push(factor("new_imei_high_value",
                      "high-value transaction from an unrecognised handset", 0.25));
    }
    if truthy(p.get("alert_integrity_fail")) {
        score += 0.35;
        f.push(factor("bank_alert_integrity_fail",
                      "SMS alert failed authenticity check — fake-alert pattern", 0.35));
    }
    if let Some(t) = num(p.get("phone_tenure_days")) {
        if t < 30.0 {
            score += 0.15;
            f.push(factor("low_phone_tenure", "number tenure under 30d", 0.15));
        }
    }
    mkresult(score, f)
}

/// 7. Ghost workers / benefit diversion.
pub fn ghost_payroll(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let rows: Vec<&Payload> = history.iter().map(|e| &e.payload).collect();
    let account = s(p.get("bank_account_hash"));
    if !account.is_empty() {
        let mut sharing: HashSet<&str> = HashSet::new();
        for r in &rows {
            if s(r.get("bank_account_hash")) == account
                && r.get("employee_id") != p.get("employee_id")
            {
                sharing.insert(s(r.get("employee_id")));
            }
        }
        if sharing.len() >= GHOST_SHARED_ACCOUNT_MIN - 1 && !sharing.is_empty() {
            score += 0.40;
            f.push(factor("shared_salary_account",
                          "salary account shared with other 'employees'", 0.40));
        }
    }
    let nid = s(p.get("identity_hash"));
    if !nid.is_empty() {
        let mut dupes: HashSet<&str> = HashSet::new();
        for r in &rows {
            if s(r.get("identity_hash")) == nid && r.get("employee_id") != p.get("employee_id") {
                dupes.insert(s(r.get("employee_id")));
            }
        }
        if !dupes.is_empty() {
            score += 0.45;
            f.push(factor("duplicate_identity",
                          "identity hash appears under other payroll ids", 0.45));
        }
    }
    if truthy(p.get("account_dormant_except_salary")) {
        score += 0.15;
        f.push(factor("salary_only_account",
                      "account shows salary credits but no living-pattern spend", 0.15));
    }
    if truthy(p.get("deceased_registry_hit")) {
        score += 0.65;
        f.push(factor("deceased_registry_hit", "identity matched a death registry record", 0.65));
    }
    mkresult(score, f)
}

/// 8. Agricultural subsidy / phantom-farmer fraud.
pub fn subsidy(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let hectares = num(p.get("farm_hectares")).unwrap_or(0.0);
    let claim = num(p.get("claim_ngn")).unwrap_or(0.0);
    if hectares > 0.0 && claim / hectares > SUBSIDY_MAX_NGN_PER_HECTARE {
        score += 0.30;
        f.push(factor("implausible_claim_ratio",
                      "claim per hectare above plausibility ceiling", 0.30));
    }
    if truthy(p.get("farm_geocode_outside_lga")) {
        score += 0.25;
        f.push(factor("farm_outside_lga",
                      "farm geolocation falls outside the registered LGA", 0.25));
    }
    let rows: Vec<&Payload> = history.iter().map(|e| &e.payload).collect();
    let nid = s(p.get("identity_hash"));
    if !nid.is_empty() {
        let mut dupes: HashSet<&str> = HashSet::new();
        for r in &rows {
            if s(r.get("identity_hash")) == nid && r.get("claim_id") != p.get("claim_id") {
                dupes.insert(s(r.get("claim_id")));
            }
        }
        if !dupes.is_empty() {
            score += 0.35;
            f.push(factor("duplicate_claimant", "identity appears on other claims", 0.35));
        }
    }
    if truthy(p.get("no_field_activity_evidence")) {
        score += 0.20;
        f.push(factor("no_field_activity",
                      "no planting/input-purchase evidence for the claimed acreage", 0.20));
    }
    mkresult(score, f)
}

/// 9. Behavioral baseline anomaly (dependency-free z-scores).
pub fn behavioral(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let mut metrics: Vec<&String> = p
        .iter()
        .filter(|(_, v)| v.is_number())
        .map(|(k, _)| k)
        .collect();
    metrics.sort();
    if metrics.is_empty() {
        f.push(factor("history_unavailable",
                      "no numeric metrics in payload — behavioral scoring skipped", 0.0));
        return mkresult(score, f);
    }
    let mut fired = 0;
    let mut any_baseline = false;
    for metric in &metrics {
        let values: Vec<f64> = history
            .iter()
            .filter_map(|e| num(e.payload.get(*metric)))
            .collect();
        if values.len() >= BEHAVIORAL_MIN_BASELINE {
            any_baseline = true;
        } else {
            continue;
        }
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        let variance =
            values.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / values.len() as f64;
        let std = variance.sqrt().max(mean * 0.01).max(1e-9);
        let current = num(p.get(*metric)).unwrap_or(0.0);
        let z = (current - mean).abs() / std;
        if z >= BEHAVIORAL_Z_BLOCK {
            score += 0.35;
            fired += 1;
            f.push(factor("behavioral_outlier_block",
                          "metric far outside subject baseline", 0.35));
        } else if z >= BEHAVIORAL_Z_REVIEW {
            score += 0.20;
            fired += 1;
            f.push(factor("behavioral_outlier_review",
                          "metric outside subject baseline", 0.20));
        }
    }
    if fired == 0 && !any_baseline {
        f.push(factor("history_unavailable",
                      "fewer than the minimum baseline points per metric — behavioral scoring skipped",
                      0.0));
    }
    mkresult(score, f)
}

/// 10. Business email compromise / invoice redirection.
pub fn bec(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    if truthy(p.get("payee_account_changed_recently")) {
        score += 0.35;
        f.push(factor("beneficiary_account_changed",
                      "beneficiary bank details changed on an existing counterparty — classic invoice-redirection setup",
                      0.35));
        if let Some(gap) = num(p.get("account_change_to_payment_hours")) {
            if gap < BEC_CHANGE_TO_PAY_HOURS {
                score += 0.20;
                f.push(factor("change_then_pay_window",
                              "payment within hours of the account change", 0.20));
            }
        }
    }
    if let Some(dist) = num(p.get("sender_domain_distance")) {
        let di = dist as i64;
        if di >= 1 && di <= 2 {
            score += 0.30;
            f.push(factor("lookalike_domain",
                          "sender domain edit distance 1-2 from the known counterparty domain (typosquat)",
                          0.30));
        }
    }
    if truthy(p.get("reply_to_differs")) {
        score += 0.25;
        f.push(factor("reply_to_mismatch", "Reply-To differs from the From domain", 0.25));
    }
    if truthy(p.get("urgency_language")) {
        score += 0.10;
        f.push(factor("urgency_pressure",
                      "message pressures immediate/off-process payment", 0.10));
    }
    let amount = num(p.get("amount_ngn")).unwrap_or(0.0);
    if let Some(avg) = num(p.get("invoice_avg_amount")) {
        if avg != 0.0 && amount > 2.0 * avg {
            score += 0.15;
            f.push(factor("invoice_amount_outlier",
                          "amount >2x this counterparty's invoice average", 0.15));
        }
    }
    if truthy(p.get("invoice_ref_breaks_series")) {
        score += 0.15;
        f.push(factor("invoice_ref_breaks_series",
                      "invoice reference breaks the counterparty's established numbering series (caller-computed series analysis — a merely NEW ref is normal)",
                      0.15));
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no prior invoice history for this counterparty — invoice-series signal skipped",
                      0.0));
    }
    mkresult(score, f)
}

/// 11. First-party credit bust-out (longitudinal).
pub fn bust_out(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let snaps = history
        .iter()
        .filter(|e| num(e.payload.get("utilization_pct")).is_some())
        .count();
    if let (Some(u), Some(t)) = (num(p.get("utilization_pct")), num(p.get("tenure_months"))) {
        if u >= BUSTOUT_UTILIZATION_PCT && t <= 24.0 {
            score += 0.30;
            f.push(factor("maxed_early_tenure",
                          "utilization maxed at early tenure", 0.30));
        }
    }
    if let Some(slope) = num(p.get("utilization_slope_3m")) {
        if slope >= BUSTOUT_UTIL_SLOPE_3M {
            score += 0.25;
            f.push(factor("utilization_ramp",
                          "utilization climbing fast over 3m", 0.25));
        }
    }
    if let Some(inq) = num(p.get("new_credit_inquiries_90d")) {
        if inq >= BUSTOUT_INQUIRIES_90D {
            score += 0.20;
            f.push(factor("credit_inquiry_burst",
                          "credit inquiry burst — last credit-grab before exit", 0.20));
        }
    }
    if truthy(p.get("on_time_streak_broken")) && snaps >= 12 {
        score += 0.20;
        f.push(factor("payment_streak_broken",
                      "first missed payment after a long clean streak — bust-out inflection",
                      0.20));
    }
    if let Some(mp) = num(p.get("min_payment_only_streak")) {
        if mp >= 3.0 {
            score += 0.15;
            f.push(factor("minimum_payment_only",
                          "minimum-only payments 3+ consecutive months", 0.15));
        }
    }
    if let Some(ratio) = num(p.get("outstanding_vs_annual_income")) {
        if ratio >= 2.0 {
            score += 0.15;
            f.push(factor("exposure_vs_income",
                          "outstanding balance is a multiple of annual income", 0.15));
        }
    }
    if truthy(p.get("cash_advance_spike")) {
        score += 0.10;
        f.push(factor("cash_advance_spike",
                      "cash advances spiked — liquidating the line", 0.10));
    }
    if snaps < BUSTOUT_MIN_SNAPSHOTS {
        f.push(factor("history_unavailable",
                      "fewer than 6 monthly credit snapshots — longitudinal signals weakened",
                      0.0));
    }
    mkresult(score, f)
}

/// 12. Synthetic identity (fabricated, not stolen).
pub fn synthetic_identity(p: &Payload, _history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    if let (Some(credit_age), Some(id_age)) =
        (num(p.get("credit_file_age_days")), num(p.get("id_issue_days")))
    {
        if credit_age < 365.0 && id_age < 365.0 {
            score += 0.25;
            f.push(factor("all_attributes_fresh",
                          "ID and credit file both young — no pre-existing footprint", 0.25));
        }
    }
    if let Some(pb) = num(p.get("piggyback_accounts")) {
        if pb >= 2.0 {
            score += 0.30;
            f.push(factor("piggybacking",
                          "authorized-user on unrelated accounts — manufactured credit depth",
                          0.30));
        }
    }
    if let Some(vel) = num(p.get("credit_velocity_first_year")) {
        if vel >= SYNTH_CREDIT_VELOCITY_FIRST_YEAR {
            score += 0.20;
            f.push(factor("first_year_credit_velocity",
                          "many tradelines opened in the file's first year", 0.20));
        }
    }
    if let Some(ac) = num(p.get("address_count_24m")) {
        if ac >= 4.0 {
            score += 0.15;
            f.push(factor("address_hopping", "many addresses in 24m", 0.15));
        }
    }
    if let Some(phone) = num(p.get("phone_tenure_days")) {
        if phone < 180.0 {
            score += 0.10;
            f.push(factor("young_phone", "phone tenure under 180d", 0.10));
        }
    }
    if truthy(p.get("no_digital_footprint")) {
        score += 0.15;
        f.push(factor("no_digital_footprint",
                      "no utility, payroll, or device history anywhere — identity exists only on credit applications",
                      0.15));
    }
    if let Some(anomaly) = num(p.get("identity_embedder_anomaly")) {
        if anomaly >= 0.7 {
            score += 0.25;
            f.push(factor("identity_embedding_anomaly",
                          "identity-embedder anomaly (ml identity space outlier)", 0.25));
        }
    }
    if truthy(p.get("id_issue_before_birth")) {
        score += 0.65;
        f.push(factor("impossible_document_dates",
                      "identity document issued before the holder's date of birth — fabricated document chain",
                      0.65));
    }
    mkresult(score, f)
}

/// 13. Procurement — ghost vendors, bid rotation, split purchases.
pub fn procurement(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    if truthy(p.get("vendor_bank_matches_employee")) {
        score += 0.65;
        f.push(factor("ghost_vendor",
                      "vendor's bank account matches an employee's — ghost-vendor diversion",
                      0.65));
    }
    let value = num(p.get("contract_value_ngn")).unwrap_or(0.0);
    if let Some(vage) = num(p.get("vendor_age_days")) {
        if vage < 90.0 && value >= 1_000_000.0 {
            score += 0.25;
            f.push(factor("young_vendor_big_contract",
                          "vendor registered recently, big contract", 0.25));
        }
    }
    if truthy(p.get("single_bid_contract")) {
        score += 0.20;
        f.push(factor("single_bid",
                      "competitive-tender contract awarded on a single bid", 0.20));
    }
    if let Some(rot) = num(p.get("bid_rotation_index")) {
        if rot >= 0.6 {
            score += 0.30;
            f.push(factor("bid_rotation",
                          "bid-rotation index high — the same vendors alternate wins in order",
                          0.30));
        }
    }
    if let Some(dev) = num(p.get("invoice_vs_peer_median_pct")) {
        if dev >= 30.0 {
            score += 0.20;
            f.push(factor("price_inflation",
                          "invoice well above peer median for the category", 0.20));
        }
    }
    let threshold = num(p.get("approval_threshold_ngn"));
    if let Some(th) = threshold {
        if th != 0.0 {
            let mut trimmed: Vec<f64> = window_days(history, 30, now)
                .iter()
                .map(|e| num(e.payload.get("amount_ngn")).unwrap_or(0.0))
                .filter(|a| *a >= 0.8 * th && *a < th)
                .collect();
            if value >= 0.8 * th && value < th {
                trimmed.push(value);
            }
            if trimmed.len() >= PROCUREMENT_SPLIT_MIN {
                score += 0.30;
                f.push(factor("split_purchase",
                              "purchases trimmed just under the approval threshold", 0.30));
            }
        }
    }
    if let Some(conc) = num(p.get("officer_vendor_repeat_concentration")) {
        if conc >= 0.8 {
            score += 0.15;
            f.push(factor("officer_vendor_capture",
                          "most of this officer's spend goes to one vendor", 0.15));
        }
    }
    if history.is_empty() && threshold.map_or(true, |t| t == 0.0) {
        f.push(factor("history_unavailable",
                      "no procurement history / approval threshold — split-purchase signal skipped",
                      0.0));
    }
    mkresult(score, f)
}

/// 14. Promo / referral / bonus abuse.
pub fn promo_abuse(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let promo = s(p.get("promo_id"));
    let redemptions: Vec<&Payload> = history
        .iter()
        .map(|e| &e.payload)
        .filter(|r| promo.is_empty() || s(r.get("promo_id")) == promo)
        .collect();
    let me = s(p.get("account_id"));
    let dev = s(p.get("device_hash"));
    if !dev.is_empty() {
        let mut dev_accounts: HashSet<&str> = HashSet::new();
        for r in &redemptions {
            if s(r.get("device_hash")) == dev && s(r.get("account_id")) != me {
                dev_accounts.insert(s(r.get("account_id")));
            }
        }
        if dev_accounts.len() >= PROMO_DEVICE_REDEMPTIONS - 1 {
            score += 0.35;
            f.push(factor("device_farm",
                          "device already redeemed this promo for other accounts", 0.35));
        }
    }
    let inst = s(p.get("instrument_hash"));
    if !inst.is_empty() {
        let mut inst_accounts: HashSet<&str> = HashSet::new();
        for r in &redemptions {
            if s(r.get("instrument_hash")) == inst && s(r.get("account_id")) != me {
                inst_accounts.insert(s(r.get("account_id")));
            }
        }
        if inst_accounts.len() >= PROMO_DEVICE_REDEMPTIONS - 1 {
            score += 0.30;
            f.push(factor("instrument_farm",
                          "funding instrument shared with other redeemers", 0.30));
        }
    }
    if let Some(age_h) = num(p.get("account_age_hours")) {
        if age_h < 24.0 {
            score += 0.20;
            f.push(factor("brand_new_account",
                          "account opened hours before redeeming", 0.20));
        }
    }
    let recent = window_days(history, 1, now);
    let mine_24h = recent
        .iter()
        .filter(|e| s(e.payload.get("account_id")) == me)
        .count();
    if mine_24h >= 5 {
        score += 0.20;
        f.push(factor("redeem_velocity",
                      "many redemptions by this account in 24h", 0.20));
    }
    if truthy(p.get("referral_cycle")) {
        score += 0.30;
        f.push(factor("referral_cycle",
                      "referral chain cycles back (A referred B who referred A)", 0.30));
    }
    if truthy(p.get("no_organic_activity")) {
        score += 0.15;
        f.push(factor("no_organic_activity",
                      "account has never transacted outside promo redemptions", 0.15));
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no promo redemption history — ring signals skipped", 0.0));
    }
    mkresult(score, f)
}

/// 15. Trade-based money laundering (TBML).
pub fn tbml(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    if let Some(dev) = num(p.get("invoice_vs_benchmark_pct")) {
        if dev.abs() >= TBML_BENCHMARK_DEVIATION_PCT {
            score += 0.35;
            f.push(factor("invoice_price_deviation",
                          "invoice deviates from the commodity benchmark (over/under-invoicing)",
                          0.35));
        }
    }
    if truthy(p.get("goods_value_mismatch")) {
        score += 0.25;
        f.push(factor("goods_value_mismatch",
                      "declared goods inconsistent with shipment capacity/manifest", 0.25));
    }
    if truthy(p.get("payment_goods_route_mismatch")) {
        score += 0.30;
        f.push(factor("third_country_payment",
                      "payment routed through a third country with no role in the trade",
                      0.30));
    }
    if truthy(p.get("circular_trade")) {
        score += 0.30;
        f.push(factor("circular_trade",
                      "goods return to the origin country through the trade chain", 0.30));
    }
    if truthy(p.get("high_risk_corridor")) {
        score += 0.20;
        f.push(factor("high_risk_corridor",
                      "corridor on the high-risk jurisdiction list", 0.20));
    }
    if let Some(cpty_age) = num(p.get("counterparty_age_days")) {
        if cpty_age < 180.0 {
            score += 0.15;
            f.push(factor("young_counterparty",
                          "trade counterparty registered recently", 0.15));
        }
    }
    if let Some(resale) = num(p.get("rapid_resale_days")) {
        if resale < 30.0 {
            score += 0.20;
            f.push(factor("rapid_resale",
                          "goods resold within days — value transfer, not commerce", 0.20));
        }
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no prior trade history for this pair — relationship signals skipped",
                      0.0));
    }
    mkresult(score, f)
}

/// 16. Insurance claims fraud.
pub fn insurance_claim(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let claims: Vec<&Payload> = window_days(history, 365, now)
        .iter()
        .map(|e| &e.payload)
        .collect();
    let me = s(p.get("claimant_id"));
    let mine = claims
        .iter()
        .filter(|c| s(c.get("claimant_id")) == me)
        .count();
    if mine >= 3 {
        score += 0.25;
        f.push(factor("repeat_claimant",
                      "several claims by this claimant in 12m", 0.25));
    }
    if let Some(age) = num(p.get("policy_age_days")) {
        if age < 30.0 {
            score += 0.25;
            f.push(factor("young_policy_claim",
                          "claim filed shortly after policy inception", 0.25));
        }
    }
    if let Some(cov) = num(p.get("claim_vs_coverage_pct")) {
        if cov >= 90.0 {
            score += 0.15;
            f.push(factor("max_coverage_claim",
                          "claim is near the coverage limit", 0.15));
        }
    }
    let prov = s(p.get("provider_id"));
    if !prov.is_empty() {
        let mut prov_claimants: HashSet<&str> = HashSet::new();
        for c in &claims {
            if s(c.get("provider_id")) == prov && s(c.get("claimant_id")) != me {
                prov_claimants.insert(s(c.get("claimant_id")));
            }
        }
        if prov_claimants.len() >= INSURANCE_PROVIDER_FANOUT {
            score += 0.30;
            f.push(factor("provider_collusion_fanout",
                          "provider appears on claims from many other claimants", 0.30));
        }
    }
    let loc = s(p.get("location"));
    let day = s(p.get("incident_date"));
    if !loc.is_empty() && !day.is_empty() {
        let mut clustered: HashSet<&str> = HashSet::new();
        for c in &claims {
            if s(c.get("location")) == loc
                && s(c.get("incident_date")) == day
                && s(c.get("claimant_id")) != me
            {
                clustered.insert(s(c.get("claimant_id")));
            }
        }
        if clustered.len() >= 2 {
            score += 0.35;
            f.push(factor("staged_accident_cluster",
                          "other claimants report an incident at the same place and date",
                          0.35));
        }
    }
    if let Some(delay) = num(p.get("documentation_delay_days")) {
        if delay >= 60.0 {
            score += 0.10;
            f.push(factor("late_documentation",
                          "supporting documents arrived long after the claim", 0.10));
        }
    }
    if let Some(upcode) = num(p.get("upcoding_index")) {
        if upcode >= 0.7 {
            score += 0.25;
            f.push(factor("upcoding",
                          "procedure-mix anomaly vs specialty baseline", 0.25));
        }
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no claims history — cluster/collusion signals skipped", 0.0));
    }
    mkresult(score, f)
}

/// 17. Telco fraud — subscription fraud, IRSF/SIM-box, Wangiri.
pub fn telco(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    if truthy(p.get("kyc_mismatch")) {
        score += 0.30;
        f.push(factor("sim_registration_mismatch",
                      "SIM registration identity does not match the subscriber (subscription fraud)",
                      0.30));
    }
    if truthy(p.get("no_payment_history")) && truthy(p.get("immediate_premium_usage")) {
        score += 0.30;
        f.push(factor("no_history_premium_usage",
                      "new line with no payment history immediately running premium usage — subscription fraud",
                      0.30));
    }
    let calls: Vec<&Payload> = window_days(history, 1, now)
        .iter()
        .map(|e| &e.payload)
        .filter(|c| s(c.get("type")) == "call")
        .collect();
    let intl_premium = calls
        .iter()
        .filter(|c| s(c.get("destination_tier")) == "intl_premium")
        .count();
    if intl_premium >= TELCO_IRSF_CALLS_24H {
        score += 0.35;
        f.push(factor("irsf_premium_burst",
                      "international premium-rate call burst in 24h (IRSF/SIM-box pattern)",
                      0.35));
    }
    if let Some(conc) = num(p.get("concurrent_calls")) {
        if conc >= 8.0 {
            score += 0.25;
            f.push(factor("concurrent_call_farm",
                          "many concurrent calls — beyond handset capability (SIM box)",
                          0.25));
        }
    }
    let mut imeis: HashSet<&str> = HashSet::new();
    for e in window_days(history, 7, now) {
        let im = s(e.payload.get("imei"));
        if !im.is_empty() {
            imeis.insert(im);
        }
    }
    if imeis.len() >= 3 {
        score += 0.20;
        f.push(factor("imei_churn", "line used from many handsets in 7d", 0.20));
    }
    let durations: Vec<f64> = calls
        .iter()
        .filter_map(|c| num(c.get("duration_s")))
        .collect();
    if !durations.is_empty() {
        let short = durations.iter().filter(|d| **d < 5.0).count();
        let short_ratio = short as f64 / durations.len() as f64;
        if short_ratio >= TELCO_WANGIRI_SHORT_RATIO {
            if let Some(cb) = num(p.get("callback_conversion")) {
                if cb >= 0.3 {
                    score += 0.30;
                    f.push(factor("wangiri_pattern",
                                  "mostly sub-5s calls with high callback conversion (one-ring scam)",
                                  0.30));
                }
            }
        }
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no call/usage history — IRSF/Wangiri signals skipped", 0.0));
    }
    mkresult(score, f)
}

/// 18. Tax / VAT fraud — missing-trader & carousel.
pub fn tax_vat(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let turnover = num(p.get("period_turnover_ngn")).unwrap_or(0.0);
    if let Some(age) = num(p.get("entity_age_days")) {
        if age < 180.0 && turnover >= VAT_CAROUSEL_TURNOVER_NGN {
            score += 0.35;
            f.push(factor("new_entity_high_turnover",
                          "very young entity with very high period turnover", 0.35));
        }
    }
    if let Some(zr) = num(p.get("zero_rated_share")) {
        if zr >= 0.8 {
            score += 0.20;
            f.push(factor("zero_rated_dominance",
                          "zero-rated sales dominate — refund-claim shaping", 0.20));
        }
    }
    if let Some(gap) = num(p.get("input_output_mismatch_pct")) {
        if gap >= 40.0 {
            score += 0.30;
            f.push(factor("input_output_gap",
                          "input-VAT claims exceed declared sales", 0.30));
        }
    }
    if truthy(p.get("supplier_chain_gap")) {
        score += 0.30;
        f.push(factor("non_filer_in_chain",
                      "a supplier in the chain is itself a non-filer (missing-trader link)",
                      0.30));
    }
    if let Some(phoenix) = num(p.get("directors_shared_with_defunct")) {
        if phoenix >= 2.0 {
            score += 0.25;
            f.push(factor("phoenix_directors",
                          "directors shared with defunct/struck-off entities", 0.25));
        }
    }
    if let Some(refunds) = num(p.get("refund_claim_velocity")) {
        if refunds >= 3.0 {
            score += 0.15;
            f.push(factor("refund_velocity",
                          "consecutive refund-claim periods", 0.15));
        }
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no filing history — chain signals skipped", 0.0));
    }
    mkresult(score, f)
}

/// 19. Romance / pig-butchering payment patterns.
///
/// Transaction-behavioural signals ONLY. ETHICS CONTRACT: no age, gender,
/// religion, ethnicity, or relationship-status attributes are read or
/// inferred — the detector scores the money pattern, never the person.
pub fn romance_scam(p: &Payload, history: &[HistoryEvent], _now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let counterparty = s(p.get("counterparty"));
    let sent: Vec<f64> = history
        .iter()
        .filter(|e| {
            s(e.payload.get("direction")) == "out"
                && s(e.payload.get("counterparty")) == counterparty
        })
        .map(|e| num(e.payload.get("amount_ngn")).unwrap_or(0.0))
        .collect();
    let total: f64 = sent.iter().sum();
    let monotonic = sent.windows(2).all(|w| w[1] >= w[0]);
    if sent.len() >= ROMANCE_MIN_TRANSFERS && total >= 500_000.0 && monotonic {
        score += 0.30;
        f.push(factor("escalating_remittances",
                      "monotonically increasing transfers to one counterparty", 0.30));
    }
    if let Some(rel_age) = num(p.get("relationship_age_days")) {
        if rel_age < 90.0 && total >= 1_000_000.0 {
            score += 0.25;
            f.push(factor("young_relationship_large_sum",
                          "large sum sent shortly after first contact", 0.25));
        }
    }
    if truthy(p.get("counterparty_never_met")) {
        score += 0.15;
        f.push(factor("never_met_counterparty",
                      "no shared-geo or co-presence evidence with the counterparty, ever",
                      0.15));
    }
    if truthy(p.get("crypto_offramp_destination")) {
        score += 0.30;
        f.push(factor("crypto_offramp",
                      "funds terminate at a crypto on/off-ramp — pig-butchering cash-out pattern",
                      0.30));
    }
    if truthy(p.get("victim_draws_on_credit")) {
        score += 0.20;
        f.push(factor("credit_funded_remittances",
                      "transfers funded by newly drawn credit — victim exhausting borrowing capacity",
                      0.20));
    }
    if let Some(mule_score) = num(p.get("counterparty_mule_score")) {
        if mule_score >= REVIEW_MIN {
            score += 0.25;
            f.push(factor("counterparty_mule_like",
                          "counterparty mule score elevated", 0.25));
        }
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no transfer history to this counterparty — escalation signal skipped",
                      0.0));
    }
    mkresult(score, f)
}

/// 20. Ad fraud — click/install fraud, SDK spoofing.
pub fn ad_fraud(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    let clicks: Vec<&Payload> = window_days(history, 1, now)
        .iter()
        .map(|e| &e.payload)
        .collect();
    let mut ctits: Vec<f64> = clicks
        .iter()
        .filter_map(|c| num(c.get("click_to_install_s")))
        .collect();
    ctits.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if ctits.len() >= AD_MIN_CTIT_SAMPLES {
        let n = ctits.len();
        let median = if n % 2 == 1 {
            ctits[n / 2]
        } else {
            (ctits[n / 2 - 1] + ctits[n / 2]) / 2.0
        };
        if median < AD_CTIT_MEDIAN_SECONDS {
            score += 0.35;
            f.push(factor("ctit_too_fast",
                          "median click-to-install too fast — humans don't install that fast (bots)",
                          0.35));
        }
    }
    let dev = s(p.get("device_hash"));
    if !dev.is_empty() {
        let dev_clicks = clicks
            .iter()
            .filter(|c| s(c.get("device_hash")) == dev)
            .count();
        if dev_clicks >= 20 {
            score += 0.25;
            f.push(factor("device_click_flood",
                          "click flood from one device in 24h", 0.25));
        }
    }
    if truthy(p.get("device_fingerprint_inconsistent")) {
        score += 0.30;
        f.push(factor("sdk_spoof",
                      "device fingerprint internally inconsistent (OS/model/SDK mismatch) — spoofed install",
                      0.30));
    }
    if truthy(p.get("emulator_signature")) {
        score += 0.30;
        f.push(factor("emulator", "emulator instrumentation signature present", 0.30));
    }
    if truthy(p.get("ip_datacenter")) {
        score += 0.20;
        f.push(factor("datacenter_ip", "click originates from a datacenter ASN", 0.20));
    }
    if let (Some(rate), Some(installs)) =
        (num(p.get("install_to_action_rate")), num(p.get("install_count")))
    {
        if installs >= 100.0 && rate < 0.01 {
            score += 0.25;
            f.push(factor("empty_conversions",
                          "many installs, near-zero post-install action rate — installs don't behave like users",
                          0.25));
        }
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no click history — CTIT/velocity signals skipped", 0.0));
    }
    mkresult(score, f)
}

/// 21. Card-present / ATM / cheque-kiting fraud.
pub fn card_atm(p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>) -> DetectorResult {
    let mut f = vec![];
    let mut score = 0.05;
    if let Some(speed) = num(p.get("speed_kmh_since_last")) {
        if speed >= CARD_IMPOSSIBLE_SPEED_KMH {
            score += 0.45;
            f.push(factor("impossible_travel",
                          "implied speed since the last card event is impossible — card is in two places",
                          0.45));
        }
    }
    let recent = window_days(history, 1, now);
    let small = recent
        .iter()
        .filter(|e| {
            let a = num(e.payload.get("amount_ngn")).unwrap_or(0.0);
            a > 0.0 && a <= 5_000.0
        })
        .count();
    if small >= 4 {
        score += 0.35;
        f.push(factor("card_testing",
                      "micro-amount authorizations in 24h — card-testing pattern", 0.35));
    }
    if let Some(atm_reports) = num(p.get("atm_fraud_reports_7d")) {
        if atm_reports >= 3.0 {
            score += 0.30;
            f.push(factor("skimming_cluster_atm",
                          "fraud reports from other cards after using this ATM in 7d", 0.30));
        }
    }
    if let Some(pin_gap) = num(p.get("pin_change_then_withdrawal_hours")) {
        if pin_gap < 2.0 {
            score += 0.25;
            f.push(factor("pin_change_cashout",
                          "withdrawal shortly after a PIN change — takeover cash-out", 0.25));
        }
    }
    if truthy(p.get("fallback_chip_to_magstripe")) {
        score += 0.15;
        f.push(factor("magstripe_fallback",
                      "chip-capable card fell back to magstripe — cloned-card pattern", 0.15));
    }
    if let Some(kite_gap) = num(p.get("deposit_withdraw_gap_hours")) {
        if kite_gap < 24.0 && truthy(p.get("deposit_unverified")) {
            score += 0.30;
            f.push(factor("cheque_kiting",
                          "withdrawal against an unverified deposit within the kiting window",
                          0.30));
        }
    }
    if history.is_empty() {
        f.push(factor("history_unavailable",
                      "no card history — velocity signals skipped", 0.0));
    }
    mkresult(score, f)
}

/// Look up a detector by canonical name.
pub fn detect(
    name: &str, p: &Payload, history: &[HistoryEvent], now: DateTime<Utc>,
) -> Option<DetectorResult> {
    let f: fn(&Payload, &[HistoryEvent], DateTime<Utc>) -> DetectorResult = match name {
        "app_scam" => app_scam,
        "mule" => mule,
        "agent" => agent,
        "loan_stacking" => loan_stacking,
        "issuance" => issuance,
        "channel" => channel,
        "ghost_payroll" => ghost_payroll,
        "subsidy" => subsidy,
        "behavioral" => behavioral,
        "bec" => bec,
        "bust_out" => bust_out,
        "synthetic_identity" => synthetic_identity,
        "procurement" => procurement,
        "promo_abuse" => promo_abuse,
        "tbml" => tbml,
        "insurance_claim" => insurance_claim,
        "telco" => telco,
        "tax_vat" => tax_vat,
        "romance_scam" => romance_scam,
        "ad_fraud" => ad_fraud,
        "card_atm" => card_atm,
        _ => return None,
    };
    Some(f(p, history, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::path::PathBuf;

    #[derive(Deserialize)]
    struct Expected {
        score: f64,
        verdict: String,
        factor_codes: Vec<String>,
    }

    #[derive(Deserialize)]
    struct Case {
        detector: String,
        payload: Payload,
        history: Vec<HistoryEvent>,
        expected: Expected,
    }

    #[derive(Deserialize)]
    struct Fixture {
        generated_at: String,
        cases: Vec<Case>,
    }

    /// Parity contract: reproduce the Python reference exactly.
    #[test]
    fn parity_with_python_reference() {
        let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.push("../../python/fraud-signals/fixtures/detector_cases.json");
        let raw = std::fs::read_to_string(&path).expect("read fixture");
        let fx: Fixture = serde_json::from_str(&raw).expect("decode fixture");
        let now = DateTime::parse_from_rfc3339(&fx.generated_at)
            .expect("parse generated_at")
            .with_timezone(&Utc);
        for (i, c) in fx.cases.iter().enumerate() {
            let r = detect(&c.detector, &c.payload, &c.history, now)
                .unwrap_or_else(|| panic!("case {i}: unknown detector {}", c.detector));
            assert_eq!(r.score, c.expected.score, "case {i} score");
            assert_eq!(r.verdict, c.expected.verdict, "case {i} verdict");
            let codes: Vec<&str> = r.factors.iter().map(|f| f.code.as_str()).collect();
            assert_eq!(codes, c.expected.factor_codes, "case {i} factor codes");
        }
    }
}

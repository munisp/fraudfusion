"""Deterministic fraud-signal detectors for developing-market patterns.

Design contract (shared across all detectors):
  * pure functions over (payload, history, now) -> (score 0..1, verdict, factors)
  * verdict bands: score >= BLOCK_MIN -> "block", >= REVIEW_MIN -> "review",
    else "clear"
  * every factor is {code, detail, weight} — explainable, additive, capped
  * NO signal is fabricated: when history is missing the factor is skipped
    and the factor list says so ("history_unavailable" note), never assumed
  * `now` defaults to wall clock; replay/backtest callers pass the pinned
    capture time so windowed detectors are reproducible

Detectors (original nine):
  1. app_scam        — authorized-push-payment / social-engineering scams
  2. mule            — money-mule account behaviour
  3. agent           — agent-banking / mobile-money agent fraud
  4. loan_stacking   — cross-lender loan stacking & bust-out
  5. issuance        — insider-issued GENUINE documents (registry anomaly)
  6. channel         — USSD / feature-phone channel fraud
  7. ghost_payroll   — ghost workers / benefit diversion
  8. subsidy         — agricultural subsidy / phantom-farmer fraud
  9. behavioral      — per-subject baseline z-score anomaly

Round 29 gap-closure detectors (fraud-type coverage audit):
 10. bec              — business email compromise / invoice redirection
 11. bust_out        — first-party credit bust-out (longitudinal)
 12. synthetic_identity — fabricated-identity credit abuse
 13. procurement     — ghost vendors, bid rotation, split purchases
 14. promo_abuse     — referral/promo/bonus farming rings
 15. tbml            — trade-based money laundering
 16. insurance_claim — staged/inflated claims, provider collusion
 17. telco           — subscription fraud, IRSF/SIM-box, Wangiri
 18. tax_vat         — missing-trader / carousel VAT fraud
 19. romance_scam    — romance/pig-butchering payment patterns
                        (transaction-behavioural signals ONLY — no
                        protected attributes, per ml ethics contract)
 20. ad_fraud        — click/install fraud, SDK spoofing
 21. card_atm        — card-present / ATM / cheque-kiting fraud
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

BLOCK_MIN = 0.70
REVIEW_MIN = 0.35

# Nigeria-specific calibration constants (documented, tunable via payload
# overrides where noted).
STRUCTURING_BELOW_NGN = 50_000.0       # common reporting-threshold dodge
AGENT_VELOCITY_SPIKE = 3.0             # x baseline tx/day
LOAN_STACKING_LENDERS = 3              # distinct lenders in window
LOAN_STACKING_WINDOW_DAYS = 14
MULE_PASS_THROUGH_MIN = 0.85           # in->out ratio within 72h
MULE_FAN_IN_MIN = 5                    # distinct senders in window
MULE_HIGH_RISK_FAN_IN_MIN = 3          # distinct HIGH-RISK senders in window
GHOST_SHARED_ACCOUNT_MIN = 2           # employees paid into one account
ISSUANCE_OFFICER_Z = 3.0               # officer velocity z-score
ISSUANCE_BENEFICIARY_BURST_MIN = 3     # certs to one beneficiary in 30d
HIGH_VALUE_SINGLE_APPROVAL_NGN = 10_000_000  # four-eyes threshold
SUBSIDY_MAX_NGN_PER_HECTARE = 150_000  # plausibility ceiling
SIM_STEPUP_WINDOW_HOURS = 168          # SIM-age step-up window (7d)
SIM_STEPUP_AMOUNT_MIN_NGN = 100_000    # step-up applies to high value
POST_SWAP_CUMULATIVE_MIN_NGN = 250_000 # cumulative step-up ceiling
BEHAVIORAL_Z_REVIEW = 3.0              # behavioral z-score bands
BEHAVIORAL_Z_BLOCK = 4.5
BEHAVIORAL_MIN_BASELINE = 10           # history points needed

# --- Round 29 constants (documented, tunable via payload overrides) ---------
BEC_CHANGE_TO_PAY_HOURS = 72           # account-change -> payment window
BUSTOUT_UTILIZATION_PCT = 95.0         # maxed-out line
BUSTOUT_UTIL_SLOPE_3M = 20.0           # utilization points gained / month
BUSTOUT_INQUIRIES_90D = 4              # new credit inquiries
BUSTOUT_MIN_SNAPSHOTS = 6              # monthly credit snapshots needed
SYNTH_CREDIT_VELOCITY_FIRST_YEAR = 6   # tradelines opened in first file year
PROCUREMENT_SPLIT_MIN = 3              # purchases trimmed under threshold
PROMO_DEVICE_REDEMPTIONS = 3           # accounts redeeming on one device
TBML_BENCHMARK_DEVIATION_PCT = 25.0    # invoice vs commodity benchmark
INSURANCE_PROVIDER_FANOUT = 5          # claimants per single provider
TELCO_IRSF_CALLS_24H = 50              # intl premium-rate calls / 24h
TELCO_WANGIRI_SHORT_RATIO = 0.9        # calls <5s share
VAT_CAROUSEL_TURNOVER_NGN = 50_000_000 # new-entity high-turnover floor
ROMANCE_MIN_TRANSFERS = 4              # escalating-transfer pattern length
AD_CTIT_MEDIAN_SECONDS = 5.0           # click-to-install bot ceiling
AD_MIN_CTIT_SAMPLES = 10
CARD_IMPOSSIBLE_SPEED_KMH = 900.0      # faster than any flight corridor


def _verdict(score: float) -> str:
    return "block" if score >= BLOCK_MIN else ("review" if score >= REVIEW_MIN
                                               else "clear")


def _cap(score: float) -> float:
    return round(min(score, 1.0), 3)


def _parse_ts(value: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def _window(events: list[dict], days: int, now: Optional[datetime] = None):
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    return [e for e in events
            if (_parse_ts(e["created_at"]) or now) >= cutoff]


# ---------------------------------------------------------------------------
# 1. APP / social-engineering scam detection
# ---------------------------------------------------------------------------

def app_scam(payload: dict[str, Any], history: list[dict],
             now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Context: payee novelty, amount vs habit, session haste, device age,
    payee mule score (fed by the mule detector via the mesh)."""
    f: list[dict] = []
    score = 0.05
    if payload.get("payee_is_new"):
        score += 0.20
        f.append({"code": "new_payee", "detail": "first-ever transfer to this payee", "weight": 0.20})
    hours = payload.get("payee_age_hours")
    if hours is not None and hours < 1:
        score += 0.15
        f.append({"code": "payee_just_added", "detail": "payee added <1h before transfer", "weight": 0.15})
    avg = payload.get("customer_avg_amount")
    amount = float(payload.get("amount_ngn") or 0)
    if avg and amount > 8 * float(avg):
        score += 0.20
        f.append({"code": "amount_outlier", "detail": f"amount {amount:.0f} >8x customer average", "weight": 0.20})
    if payload.get("session_seconds") is not None and payload["session_seconds"] < 45:
        score += 0.15
        f.append({"code": "rushed_session", "detail": "transfer completed in <45s — coercion pattern", "weight": 0.15})
    if payload.get("device_is_new"):
        score += 0.10
        f.append({"code": "new_device", "detail": "unrecognised device", "weight": 0.10})
    mule = payload.get("payee_mule_score")
    if mule is not None and float(mule) >= REVIEW_MIN:
        score += 0.25
        f.append({"code": "payee_mule_like", "detail": f"payee mule score {mule}", "weight": 0.25})
    if not history and payload.get("customer_avg_amount") is None:
        f.append({"code": "history_unavailable", "detail": "no spending history supplied — amount-outlier signal skipped", "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 2. Money-mule behaviour
# ---------------------------------------------------------------------------

def mule(payload: dict[str, Any], history: list[dict],
         now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """History: the account's recent transfer events (in/out, counterparty)."""
    f: list[dict] = []
    score = 0.05
    txs = [e["payload"] for e in _window(history, 7, now)]
    incoming = [t for t in txs if t.get("direction") == "in"]
    outgoing = [t for t in txs if t.get("direction") == "out"]
    in_sum = sum(float(t.get("amount_ngn") or 0) for t in incoming)
    out_sum = sum(float(t.get("amount_ngn") or 0) for t in outgoing)
    if in_sum > 0 and out_sum / in_sum >= MULE_PASS_THROUGH_MIN:
        score += 0.35
        f.append({"code": "pass_through", "detail": f"{out_sum/in_sum:.0%} of inbound funds forwarded within the window", "weight": 0.35})
    senders = {t.get("counterparty") for t in incoming if t.get("counterparty")}
    if len(senders) >= MULE_FAN_IN_MIN:
        score += 0.25
        f.append({"code": "fan_in", "detail": f"{len(senders)} distinct senders in 7d", "weight": 0.25})
    # Sender-risk propagation: even a SMALL fan-in is damning when the
    # senders themselves score high (each sender's own mule/scam score is
    # annotated onto the event by the caller — mesh composition makes this
    # cross-account rather than single-account detection).
    risky = {t.get("counterparty") for t in incoming
             if t.get("counterparty")
             and float(t.get("counterparty_risk") or 0) >= REVIEW_MIN}
    if len(risky) >= MULE_HIGH_RISK_FAN_IN_MIN:
        score += 0.30
        f.append({"code": "high_risk_fan_in",
                  "detail": f"{len(risky)} distinct senders with elevated own-risk scores",
                  "weight": 0.30})
    if payload.get("dormant_days_before") is not None and payload["dormant_days_before"] >= 90 and txs:
        score += 0.20
        f.append({"code": "dormancy_burst", "detail": f"{payload['dormant_days_before']}d dormant, sudden activity", "weight": 0.20})
    if payload.get("shared_device_accounts") is not None and payload["shared_device_accounts"] >= 3:
        score += 0.20
        f.append({"code": "shared_device_cluster", "detail": f"device shared with {payload['shared_device_accounts']} accounts", "weight": 0.20})
    if not txs:
        f.append({"code": "history_unavailable", "detail": "no recent transfer events — behavioural signals skipped", "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 3. Agent-banking / mobile-money agent fraud
# ---------------------------------------------------------------------------

def agent(payload: dict[str, Any], history: list[dict],
          now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """History: the agent's transaction events (amount, type, location)."""
    f: list[dict] = []
    score = 0.05
    txs = [e["payload"] for e in _window(history, 1, now)]
    baseline = float(payload.get("baseline_tx_per_day") or 0)
    if baseline > 0 and len(txs) > AGENT_VELOCITY_SPIKE * baseline:
        score += 0.25
        f.append({"code": "velocity_spike", "detail": f"{len(txs)} tx today vs {baseline:.0f} baseline", "weight": 0.25})
    cashouts = [float(t.get("amount_ngn") or 0) for t in txs if t.get("type") == "cash_out"]
    near = [a for a in cashouts if STRUCTURING_BELOW_NGN * 0.9 <= a < STRUCTURING_BELOW_NGN]
    if len(near) >= 3:
        score += 0.35
        f.append({"code": "structuring", "detail": f"{len(near)} cash-outs clustered just below N{STRUCTURING_BELOW_NGN:,.0f}", "weight": 0.35})
    dist = payload.get("distance_from_registered_km")
    if dist is not None and float(dist) > 5:
        score += 0.20
        f.append({"code": "off_location", "detail": f"operating {dist}km from registered location", "weight": 0.20})
    if payload.get("float_mismatch_ngn") is not None and abs(float(payload["float_mismatch_ngn"])) > 100_000:
        score += 0.25
        f.append({"code": "float_diversion", "detail": f"float/ledger mismatch N{payload['float_mismatch_ngn']:,.0f}", "weight": 0.25})
    if not txs and baseline == 0:
        f.append({"code": "history_unavailable", "detail": "no agent activity history — velocity/structuring skipped", "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 4. Loan stacking / bust-out
# ---------------------------------------------------------------------------

def loan_stacking(payload: dict[str, Any], history: list[dict],
                  now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """History: the applicant's loan-application events across lenders."""
    f: list[dict] = []
    score = 0.05
    apps = [e["payload"] for e in _window(history, LOAN_STACKING_WINDOW_DAYS, now)]
    lenders = {a.get("lender_id") for a in apps if a.get("lender_id")}
    if len(lenders) >= LOAN_STACKING_LENDERS:
        score += 0.40
        f.append({"code": "multi_lender_stack", "detail": f"applications at {len(lenders)} lenders in {LOAN_STACKING_WINDOW_DAYS}d", "weight": 0.40})
    if payload.get("first_payment_default"):
        score += 0.35
        f.append({"code": "first_payment_default", "detail": "prior loan defaulted on first payment (bust-out signal)", "weight": 0.35})
    if payload.get("thin_file"):
        score += 0.10
        f.append({"code": "thin_file", "detail": "no credit history — synthetic-identity risk", "weight": 0.10})
    doc_score = payload.get("document_authenticity_score")
    if doc_score is not None and float(doc_score) >= 50:
        score += 0.25
        f.append({"code": "forged_income_docs", "detail": f"document engine authenticity score {doc_score} (forgery suspected)", "weight": 0.25})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 5. Insider-issued genuine documents (registry issuance anomaly)
# ---------------------------------------------------------------------------

def issuance(payload: dict[str, Any], history: list[dict],
             now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """A genuine document can still be fraudulently ISSUED. History: the
    issuing officer's issuance events; payload carries the record under
    review plus peer-officer baselines."""
    f: list[dict] = []
    score = 0.05
    officer_today = len(_window(history, 1, now))
    peer_mean = payload.get("peer_officer_mean_per_day")
    peer_std = payload.get("peer_officer_std_per_day")
    if peer_mean is not None and peer_std:
        z = (officer_today - float(peer_mean)) / max(float(peer_std), 0.1)
        if z >= ISSUANCE_OFFICER_Z:
            score += 0.35
            f.append({"code": "officer_velocity_outlier", "detail": f"officer issued {officer_today} today (z={z:.1f} vs peers)", "weight": 0.35})
    hour = payload.get("issued_hour_local")
    if hour is not None and (int(hour) < 6 or int(hour) >= 22):
        score += 0.15
        f.append({"code": "after_hours_issuance", "detail": f"issued at {hour}:00 local", "weight": 0.15})
    if payload.get("sequence_gap"):
        score += 0.20
        f.append({"code": "certificate_sequence_gap", "detail": "certificate number falls in a skipped sequence block", "weight": 0.20})
    if payload.get("registry_survey_mismatch"):
        score += 0.30
        f.append({"code": "registry_survey_mismatch", "detail": "registry record's survey hash != physical survey plan", "weight": 0.30})
    # Beneficiary-side anomaly: a slow insider evades officer velocity, but
    # the RECEIVER can't hide accumulating certificates fast (land-grab via
    # patient insider).
    burst = payload.get("beneficiary_certificates_30d")
    if burst is not None and int(burst) >= ISSUANCE_BENEFICIARY_BURST_MIN:
        score += 0.25
        f.append({"code": "beneficiary_issuance_burst",
                  "detail": f"beneficiary received {burst} certificates in 30d",
                  "weight": 0.25})
    # Four-eyes: a single approval on a high-value certificate is a control
    # violation regardless of officer velocity.
    value = float(payload.get("certificate_value_ngn") or 0)
    if value >= HIGH_VALUE_SINGLE_APPROVAL_NGN and int(payload.get("approvals") or 1) < 2:
        score += 0.20
        f.append({"code": "high_value_single_approval",
                  "detail": f"certificate value N{value:,.0f} approved by a single officer — four-eyes required",
                  "weight": 0.20})
    if not history and peer_mean is None:
        f.append({"code": "history_unavailable", "detail": "no officer issuance baseline — velocity signal skipped", "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 6. USSD / feature-phone channel fraud
# ---------------------------------------------------------------------------

def channel(payload: dict[str, Any], history: list[dict],
            now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    f: list[dict] = []
    score = 0.05
    sim_hours = payload.get("sim_change_hours")
    if payload.get("channel") == "ussd" and sim_hours is not None \
            and float(sim_hours) < 24:
        score += 0.40
        f.append({"code": "ussd_after_sim_change", "detail": "USSD session <24h after SIM swap/change", "weight": 0.40})
    # SIM-age step-up: the 24h hard cliff let patient swappers wait a day.
    # High-value transactions within a WEEK of a SIM change still escalate —
    # scrutiny scales with SIM age and amount, not a fixed cliff.
    if sim_hours is not None and 24 <= float(sim_hours) < SIM_STEPUP_WINDOW_HOURS \
            and float(payload.get("amount_ngn") or 0) >= SIM_STEPUP_AMOUNT_MIN_NGN:
        score += 0.30
        f.append({"code": "sim_age_high_value_stepup",
                  "detail": f"high-value transaction {float(sim_hours):.0f}h after SIM change (step-up window {SIM_STEPUP_WINDOW_HOURS}h)",
                  "weight": 0.30})
    # Cumulative step-up: many sub-₦100k moves after a swap evade the
    # single-transaction step-up — so sum everything moved since the swap.
    # Closes the residual low-value lane of the SIM-swap gap.
    if sim_hours is not None and float(sim_hours) < SIM_STEPUP_WINDOW_HOURS:
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(hours=float(sim_hours))
        post_swap = sum(
            float(e["payload"].get("amount_ngn") or 0) for e in history
            if (_parse_ts(e.get("created_at", "")) or cutoff) >= cutoff)
        total = post_swap + float(payload.get("amount_ngn") or 0)
        if total >= POST_SWAP_CUMULATIVE_MIN_NGN:
            score += 0.25
            f.append({"code": "post_swap_cumulative_stepup",
                      "detail": f"N{total:,.0f} moved within {float(sim_hours):.0f}h of SIM change (cumulative step-up)",
                      "weight": 0.25})
    if payload.get("imei_is_new") and float(payload.get("amount_ngn") or 0) > 100_000:
        score += 0.25
        f.append({"code": "new_imei_high_value", "detail": "high-value transaction from an unrecognised handset", "weight": 0.25})
    if payload.get("alert_integrity_fail"):
        score += 0.35
        f.append({"code": "bank_alert_integrity_fail", "detail": "SMS alert failed authenticity check — fake-alert pattern", "weight": 0.35})
    tenure_days = payload.get("phone_tenure_days")
    if tenure_days is not None and int(tenure_days) < 30:
        score += 0.15
        f.append({"code": "low_phone_tenure", "detail": f"number tenure {tenure_days}d", "weight": 0.15})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 7. Ghost workers / benefit diversion
# ---------------------------------------------------------------------------

def ghost_payroll(payload: dict[str, Any], history: list[dict],
                  now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the payroll row under review. History: the employer's payroll
    rows (used for shared-account / duplicate-identity detection)."""
    f: list[dict] = []
    score = 0.05
    rows = [e["payload"] for e in history]
    account = payload.get("bank_account_hash")
    if account:
        sharing = {r.get("employee_id") for r in rows
                   if r.get("bank_account_hash") == account
                   and r.get("employee_id") != payload.get("employee_id")}
        if len(sharing) >= GHOST_SHARED_ACCOUNT_MIN - 1 and sharing:
            score += 0.40
            f.append({"code": "shared_salary_account", "detail": f"salary account shared with {len(sharing)} other 'employees'", "weight": 0.40})
    nid = payload.get("identity_hash")
    if nid:
        dupes = {r.get("employee_id") for r in rows
                 if r.get("identity_hash") == nid
                 and r.get("employee_id") != payload.get("employee_id")}
        if dupes:
            score += 0.45
            f.append({"code": "duplicate_identity", "detail": f"identity hash appears under {len(dupes)} other payroll ids", "weight": 0.45})
    if payload.get("account_dormant_except_salary"):
        score += 0.15
        f.append({"code": "salary_only_account", "detail": "account shows salary credits but no living-pattern spend", "weight": 0.15})
    if payload.get("deceased_registry_hit"):
        score += 0.65
        f.append({"code": "deceased_registry_hit", "detail": "identity matched a death registry record", "weight": 0.65})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 8. Agricultural subsidy / phantom-farmer fraud
# ---------------------------------------------------------------------------

def subsidy(payload: dict[str, Any], history: list[dict],
            now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    f: list[dict] = []
    score = 0.05
    hectares = float(payload.get("farm_hectares") or 0)
    claim = float(payload.get("claim_ngn") or 0)
    if hectares > 0 and claim / hectares > SUBSIDY_MAX_NGN_PER_HECTARE:
        score += 0.30
        f.append({"code": "implausible_claim_ratio", "detail": f"N{claim/hectares:,.0f}/ha claimed (ceiling N{SUBSIDY_MAX_NGN_PER_HECTARE:,.0f})", "weight": 0.30})
    if payload.get("farm_geocode_outside_lga"):
        score += 0.25
        f.append({"code": "farm_outside_lga", "detail": "farm geolocation falls outside the registered LGA", "weight": 0.25})
    rows = [e["payload"] for e in history]
    nid = payload.get("identity_hash")
    if nid:
        dupes = {r.get("claim_id") for r in rows
                 if r.get("identity_hash") == nid
                 and r.get("claim_id") != payload.get("claim_id")}
        if dupes:
            score += 0.35
            f.append({"code": "duplicate_claimant", "detail": f"identity appears on {len(dupes)} other claims", "weight": 0.35})
    if payload.get("no_field_activity_evidence"):
        score += 0.20
        f.append({"code": "no_field_activity", "detail": "no planting/input-purchase evidence for the claimed acreage", "weight": 0.20})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 9. Behavioral baseline anomaly (lightweight ML, no heavy deps)
# ---------------------------------------------------------------------------

def behavioral(payload: dict[str, Any], history: list[dict],
               now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Per-subject behavioral baseline scoring. For each numeric metric the
    subject has history for (amount_ngn, session_seconds, ...), compute the
    population mean/std over the history window and the z-score of the
    current payload value. Honest by construction: with fewer than
    BEHAVIORAL_MIN_BASELINE history points the detector says so and scores
    nothing — it never invents a baseline.

    This is deliberately dependency-free (z-scores, not a trained model): it
    runs identically in all four language ports. It is the honest 'ML-lite'
    layer — a trained model can later replace it behind the same
    (payload, history) -> (score, verdict, factors) contract."""
    f: list[dict] = []
    score = 0.05
    metrics = [k for k, v in payload.items()
               if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not metrics:
        f.append({"code": "history_unavailable",
                  "detail": "no numeric metrics in payload — behavioral scoring skipped",
                  "weight": 0.0})
        return _cap(score), _verdict(_cap(score)), f
    fired = 0
    for metric in sorted(metrics):
        values = [float(e["payload"][metric]) for e in history
                  if isinstance(e.get("payload", {}).get(metric), (int, float))
                  and not isinstance(e["payload"].get(metric), bool)]
        if len(values) < BEHAVIORAL_MIN_BASELINE:
            continue
        mean = sum(values) / len(values)
        var = sum((v - mean) ** 2 for v in values) / len(values)
        std = max(var ** 0.5, mean * 0.01, 1e-9)
        z = abs(float(payload[metric]) - mean) / std
        if z >= BEHAVIORAL_Z_BLOCK:
            score += 0.35
            fired += 1
            f.append({"code": "behavioral_outlier_block",
                      "detail": f"{metric} z={z:.1f} vs subject baseline "
                                f"(mean {mean:,.0f}, n={len(values)})",
                      "weight": 0.35})
        elif z >= BEHAVIORAL_Z_REVIEW:
            score += 0.20
            fired += 1
            f.append({"code": "behavioral_outlier_review",
                      "detail": f"{metric} z={z:.1f} vs subject baseline "
                                f"(mean {mean:,.0f}, n={len(values)})",
                      "weight": 0.20})
    if not fired and not any(
            sum(1 for e in history
                if isinstance(e.get("payload", {}).get(m), (int, float)))
            >= BEHAVIORAL_MIN_BASELINE for m in metrics):
        f.append({"code": "history_unavailable",
                  "detail": f"fewer than {BEHAVIORAL_MIN_BASELINE} baseline "
                            "points per metric — behavioral scoring skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# Round 29 detectors follow below; the DETECTORS registry is at the end.


# ---------------------------------------------------------------------------
# 10. Business email compromise / invoice redirection (BEC / CEO fraud)
# ---------------------------------------------------------------------------

def bec(payload: dict[str, Any], history: list[dict],
        now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """The payment-instruction event under review. History: prior invoice
    payments to this counterparty (invoice_ref, counterparty_account).

    BEC is a payment-INSTRUCTION attack: the goods may be real, the account
    is not. Signals are instruction-change and impersonation patterns."""
    f: list[dict] = []
    score = 0.05
    if payload.get("payee_account_changed_recently"):
        score += 0.35
        f.append({"code": "beneficiary_account_changed",
                  "detail": "beneficiary bank details changed on an existing "
                            "counterparty — classic invoice-redirection setup",
                  "weight": 0.35})
        gap = payload.get("account_change_to_payment_hours")
        if gap is not None and float(gap) < BEC_CHANGE_TO_PAY_HOURS:
            score += 0.20
            f.append({"code": "change_then_pay_window",
                      "detail": f"payment {float(gap):.0f}h after the account "
                                f"change (window {BEC_CHANGE_TO_PAY_HOURS}h)",
                      "weight": 0.20})
    dist = payload.get("sender_domain_distance")
    if dist is not None and 1 <= int(dist) <= 2:
        score += 0.30
        f.append({"code": "lookalike_domain",
                  "detail": f"sender domain edit distance {dist} from the "
                            "known counterparty domain (typosquat)",
                  "weight": 0.30})
    if payload.get("reply_to_differs"):
        score += 0.25
        f.append({"code": "reply_to_mismatch",
                  "detail": "Reply-To differs from the From domain",
                  "weight": 0.25})
    if payload.get("urgency_language"):
        score += 0.10
        f.append({"code": "urgency_pressure",
                  "detail": "message pressures immediate/off-process payment",
                  "weight": 0.10})
    avg = payload.get("invoice_avg_amount")
    amount = float(payload.get("amount_ngn") or 0)
    if avg and amount > 2 * float(avg):
        score += 0.15
        f.append({"code": "invoice_amount_outlier",
                  "detail": f"amount {amount:,.0f} >2x this counterparty's "
                            "invoice average",
                  "weight": 0.15})
    if payload.get("invoice_ref_breaks_series"):
        score += 0.15
        f.append({"code": "invoice_ref_breaks_series",
                  "detail": "invoice reference breaks the counterparty's "
                            "established numbering series (caller-computed "
                            "series analysis — a merely NEW ref is normal)",
                  "weight": 0.15})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no prior invoice history for this counterparty "
                            "— invoice-series signal skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 11. First-party credit bust-out (longitudinal)
# ---------------------------------------------------------------------------

def bust_out(payload: dict[str, Any], history: list[dict],
             now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """History: monthly credit snapshots {utilization_pct, paid_in_full}.
    Bust-out is slow: build a file, behave, then max everything and vanish.
    loan_stacking catches the simultaneous-application variant; this catches
    the patient one."""
    f: list[dict] = []
    score = 0.05
    snaps = [e["payload"] for e in history
             if isinstance(e.get("payload", {}).get("utilization_pct"),
                           (int, float))]
    util = payload.get("utilization_pct")
    tenure = payload.get("tenure_months")
    if util is not None and float(util) >= BUSTOUT_UTILIZATION_PCT \
            and tenure is not None and int(tenure) <= 24:
        score += 0.30
        f.append({"code": "maxed_early_tenure",
                  "detail": f"utilization {float(util):.0f}% at "
                            f"{int(tenure)} months tenure",
                  "weight": 0.30})
    slope = payload.get("utilization_slope_3m")
    if slope is not None and float(slope) >= BUSTOUT_UTIL_SLOPE_3M:
        score += 0.25
        f.append({"code": "utilization_ramp",
                  "detail": f"utilization climbing {float(slope):.0f} pts/"
                            "month over 3m",
                  "weight": 0.25})
    inq = payload.get("new_credit_inquiries_90d")
    if inq is not None and int(inq) >= BUSTOUT_INQUIRIES_90D:
        score += 0.20
        f.append({"code": "credit_inquiry_burst",
                  "detail": f"{int(inq)} credit inquiries in 90d — last "
                            "credit-grab before exit",
                  "weight": 0.20})
    if payload.get("on_time_streak_broken") and len(snaps) >= 12:
        score += 0.20
        f.append({"code": "payment_streak_broken",
                  "detail": "first missed payment after a long clean streak "
                            "— bust-out inflection",
                  "weight": 0.20})
    if payload.get("min_payment_only_streak") is not None \
            and int(payload["min_payment_only_streak"]) >= 3:
        score += 0.15
        f.append({"code": "minimum_payment_only",
                  "detail": "minimum-only payments 3+ consecutive months",
                  "weight": 0.15})
    ratio = payload.get("outstanding_vs_annual_income")
    if ratio is not None and float(ratio) >= 2.0:
        score += 0.15
        f.append({"code": "exposure_vs_income",
                  "detail": f"outstanding {float(ratio):.1f}x annual income",
                  "weight": 0.15})
    if payload.get("cash_advance_spike"):
        score += 0.10
        f.append({"code": "cash_advance_spike",
                  "detail": "cash advances spiked — liquidating the line",
                  "weight": 0.10})
    if len(snaps) < BUSTOUT_MIN_SNAPSHOTS:
        f.append({"code": "history_unavailable",
                  "detail": f"fewer than {BUSTOUT_MIN_SNAPSHOTS} monthly "
                            "credit snapshots — longitudinal signals weakened",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 12. Synthetic identity (fabricated, not stolen)
# ---------------------------------------------------------------------------

def synthetic_identity(payload: dict[str, Any], history: list[dict],
                       now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Identity-attribute age/consistency signals. Synthetic identities fail
    TIME arithmetic: every attribute is young, yet the file pretends to be an
    adult with credit. Theft detectors don't catch these — nothing is stolen."""
    f: list[dict] = []
    score = 0.05
    credit_age = payload.get("credit_file_age_days")
    id_age = payload.get("id_issue_days")
    if credit_age is not None and id_age is not None \
            and int(credit_age) < 365 and int(id_age) < 365:
        score += 0.25
        f.append({"code": "all_attributes_fresh",
                  "detail": f"ID issued {int(id_age)}d ago, credit file "
                            f"{int(credit_age)}d old — no pre-existing footprint",
                  "weight": 0.25})
    if payload.get("piggyback_accounts") is not None \
            and int(payload["piggyback_accounts"]) >= 2:
        score += 0.30
        f.append({"code": "piggybacking",
                  "detail": f"authorized-user on "
                            f"{int(payload['piggyback_accounts'])} unrelated "
                            "accounts — manufactured credit depth",
                  "weight": 0.30})
    vel = payload.get("credit_velocity_first_year")
    if vel is not None and int(vel) >= SYNTH_CREDIT_VELOCITY_FIRST_YEAR:
        score += 0.20
        f.append({"code": "first_year_credit_velocity",
                  "detail": f"{int(vel)} tradelines opened in the file's "
                            "first year",
                  "weight": 0.20})
    if payload.get("address_count_24m") is not None \
            and int(payload["address_count_24m"]) >= 4:
        score += 0.15
        f.append({"code": "address_hopping",
                  "detail": f"{int(payload['address_count_24m'])} addresses "
                            "in 24m",
                  "weight": 0.15})
    phone = payload.get("phone_tenure_days")
    if phone is not None and int(phone) < 180:
        score += 0.10
        f.append({"code": "young_phone",
                  "detail": f"phone tenure {int(phone)}d",
                  "weight": 0.10})
    if payload.get("no_digital_footprint"):
        score += 0.15
        f.append({"code": "no_digital_footprint",
                  "detail": "no utility, payroll, or device history anywhere "
                            "— identity exists only on credit applications",
                  "weight": 0.15})
    anomaly = payload.get("identity_embedder_anomaly")
    if anomaly is not None and float(anomaly) >= 0.7:
        score += 0.25
        f.append({"code": "identity_embedding_anomaly",
                  "detail": f"identity-embedder anomaly {float(anomaly):.2f} "
                            "(ml identity space outlier)",
                  "weight": 0.25})
    if payload.get("id_issue_before_birth"):
        score += 0.65
        f.append({"code": "impossible_document_dates",
                  "detail": "identity document issued before the holder's "
                            "date of birth — fabricated document chain",
                  "weight": 0.65})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 13. Procurement — ghost vendors, bid rotation, split purchases
# ---------------------------------------------------------------------------

def procurement(payload: dict[str, Any], history: list[dict],
                now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the vendor/purchase-order under review. History: the buying
    entity's procurement events {vendor_id, amount_ngn, officer_id}.

    Split-purchase evasion is computed IN the detector (amounts trimmed under
    the approval threshold across the 30d window); collusion patterns whose
    computation needs cross-entity data (bid rotation index) are caller-fed
    and honestly skipped when absent."""
    f: list[dict] = []
    score = 0.05
    if payload.get("vendor_bank_matches_employee"):
        score += 0.65
        f.append({"code": "ghost_vendor",
                  "detail": "vendor's bank account matches an employee's — "
                            "ghost-vendor diversion",
                  "weight": 0.65})
    vage = payload.get("vendor_age_days")
    value = float(payload.get("contract_value_ngn") or 0)
    if vage is not None and int(vage) < 90 and value >= 1_000_000:
        score += 0.25
        f.append({"code": "young_vendor_big_contract",
                  "detail": f"vendor registered {int(vage)}d ago, contract "
                            f"N{value:,.0f}",
                  "weight": 0.25})
    if payload.get("single_bid_contract"):
        score += 0.20
        f.append({"code": "single_bid",
                  "detail": "competitive-tender contract awarded on a "
                            "single bid",
                  "weight": 0.20})
    rot = payload.get("bid_rotation_index")
    if rot is not None and float(rot) >= 0.6:
        score += 0.30
        f.append({"code": "bid_rotation",
                  "detail": f"bid-rotation index {float(rot):.2f} — the same "
                            "vendors alternate wins in order",
                  "weight": 0.30})
    dev = payload.get("invoice_vs_peer_median_pct")
    if dev is not None and float(dev) >= 30:
        score += 0.20
        f.append({"code": "price_inflation",
                  "detail": f"invoice {float(dev):.0f}% above peer median "
                            "for the category",
                  "weight": 0.20})
    threshold = payload.get("approval_threshold_ngn")
    if threshold:
        th = float(threshold)
        recent = [float(e["payload"].get("amount_ngn") or 0)
                  for e in _window(history, 30, now)]
        trimmed = [a for a in recent if 0.8 * th <= a < th]
        if value >= 0.8 * th and value < th:
            trimmed.append(value)
        if len(trimmed) >= PROCUREMENT_SPLIT_MIN:
            score += 0.30
            f.append({"code": "split_purchase",
                      "detail": f"{len(trimmed)} purchases in 30d trimmed "
                                f"just under the N{th:,.0f} approval "
                                "threshold",
                      "weight": 0.30})
    conc = payload.get("officer_vendor_repeat_concentration")
    if conc is not None and float(conc) >= 0.8:
        score += 0.15
        f.append({"code": "officer_vendor_capture",
                  "detail": f"{float(conc):.0%} of this officer's spend goes "
                            "to one vendor",
                  "weight": 0.15})
    if not history and not threshold:
        f.append({"code": "history_unavailable",
                  "detail": "no procurement history / approval threshold — "
                            "split-purchase signal skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 14. Promo / referral / bonus abuse
# ---------------------------------------------------------------------------

def promo_abuse(payload: dict[str, Any], history: list[dict],
                now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the redemption under review. History: redemption events for
    this promo across accounts {account_id, device_hash, instrument_hash}."""
    f: list[dict] = []
    score = 0.05
    promo = payload.get("promo_id")
    redemptions = [e["payload"] for e in history
                   if not promo or e.get("payload", {}).get("promo_id") == promo]
    me = payload.get("account_id")
    dev = payload.get("device_hash")
    if dev:
        dev_accounts = {r.get("account_id") for r in redemptions
                        if r.get("device_hash") == dev
                        and r.get("account_id") != me}
        if len(dev_accounts) >= PROMO_DEVICE_REDEMPTIONS - 1:
            score += 0.35
            f.append({"code": "device_farm",
                      "detail": f"device already redeemed this promo for "
                                f"{len(dev_accounts)} other accounts",
                      "weight": 0.35})
    inst = payload.get("instrument_hash")
    if inst:
        inst_accounts = {r.get("account_id") for r in redemptions
                         if r.get("instrument_hash") == inst
                         and r.get("account_id") != me}
        if len(inst_accounts) >= PROMO_DEVICE_REDEMPTIONS - 1:
            score += 0.30
            f.append({"code": "instrument_farm",
                      "detail": f"funding instrument shared with "
                                f"{len(inst_accounts)} other redeemers",
                      "weight": 0.30})
    age_h = payload.get("account_age_hours")
    if age_h is not None and float(age_h) < 24:
        score += 0.20
        f.append({"code": "brand_new_account",
                  "detail": f"account opened {float(age_h):.1f}h before "
                            "redeeming",
                  "weight": 0.20})
    recent = _window(history, 1, now)
    mine_24h = [e for e in recent if e.get("payload", {}).get("account_id") == me]
    if len(mine_24h) >= 5:
        score += 0.20
        f.append({"code": "redeem_velocity",
                  "detail": f"{len(mine_24h)} redemptions by this account "
                            "in 24h",
                  "weight": 0.20})
    if payload.get("referral_cycle"):
        score += 0.30
        f.append({"code": "referral_cycle",
                  "detail": "referral chain cycles back (A referred B who "
                            "referred A)",
                  "weight": 0.30})
    if payload.get("no_organic_activity"):
        score += 0.15
        f.append({"code": "no_organic_activity",
                  "detail": "account has never transacted outside promo "
                            "redemptions",
                  "weight": 0.15})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no promo redemption history — ring signals "
                            "skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 15. Trade-based money laundering (TBML)
# ---------------------------------------------------------------------------

def tbml(payload: dict[str, Any], history: list[dict],
         now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the trade transaction (invoice, goods, route). Value
    manipulation moves money without touching a payment rail — the payment
    looks clean while the INVOICE lies."""
    f: list[dict] = []
    score = 0.05
    dev = payload.get("invoice_vs_benchmark_pct")
    if dev is not None and abs(float(dev)) >= TBML_BENCHMARK_DEVIATION_PCT:
        score += 0.35
        f.append({"code": "invoice_price_deviation",
                  "detail": f"invoice deviates {abs(float(dev)):.0f}% from "
                            "the commodity benchmark (over/under-invoicing)",
                  "weight": 0.35})
    if payload.get("goods_value_mismatch"):
        score += 0.25
        f.append({"code": "goods_value_mismatch",
                  "detail": "declared goods inconsistent with shipment "
                            "capacity/manifest",
                  "weight": 0.25})
    if payload.get("payment_goods_route_mismatch"):
        score += 0.30
        f.append({"code": "third_country_payment",
                  "detail": "payment routed through a third country with no "
                            "role in the trade",
                  "weight": 0.30})
    if payload.get("circular_trade"):
        score += 0.30
        f.append({"code": "circular_trade",
                  "detail": "goods return to the origin country through the "
                            "trade chain",
                  "weight": 0.30})
    if payload.get("high_risk_corridor"):
        score += 0.20
        f.append({"code": "high_risk_corridor",
                  "detail": "corridor on the high-risk jurisdiction list",
                  "weight": 0.20})
    cpty_age = payload.get("counterparty_age_days")
    if cpty_age is not None and int(cpty_age) < 180:
        score += 0.15
        f.append({"code": "young_counterparty",
                  "detail": f"trade counterparty registered "
                            f"{int(cpty_age)}d ago",
                  "weight": 0.15})
    resale = payload.get("rapid_resale_days")
    if resale is not None and int(resale) < 30:
        score += 0.20
        f.append({"code": "rapid_resale",
                  "detail": f"goods resold within {int(resale)}d — value "
                            "transfer, not commerce",
                  "weight": 0.20})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no prior trade history for this pair — "
                            "relationship signals skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 16. Insurance claims fraud
# ---------------------------------------------------------------------------

def insurance_claim(payload: dict[str, Any], history: list[dict],
                    now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the claim. History: claims known to the platform
    {claimant_id, provider_id, location, incident_date}. Provider collusion
    and staged-accident clusters are cross-claimant patterns computed over
    the history window."""
    f: list[dict] = []
    score = 0.05
    claims = [e["payload"] for e in _window(history, 365, now)]
    me = payload.get("claimant_id")
    mine = [c for c in claims if c.get("claimant_id") == me]
    if len(mine) >= 3:
        score += 0.25
        f.append({"code": "repeat_claimant",
                  "detail": f"{len(mine)} claims by this claimant in 12m",
                  "weight": 0.25})
    age = payload.get("policy_age_days")
    if age is not None and int(age) < 30:
        score += 0.25
        f.append({"code": "young_policy_claim",
                  "detail": f"claim filed {int(age)}d after policy inception",
                  "weight": 0.25})
    cov = payload.get("claim_vs_coverage_pct")
    if cov is not None and float(cov) >= 90:
        score += 0.15
        f.append({"code": "max_coverage_claim",
                  "detail": f"claim is {float(cov):.0f}% of the coverage "
                            "limit",
                  "weight": 0.15})
    prov = payload.get("provider_id")
    if prov:
        prov_claimants = {c.get("claimant_id") for c in claims
                          if c.get("provider_id") == prov
                          and c.get("claimant_id") != me}
        if len(prov_claimants) >= INSURANCE_PROVIDER_FANOUT:
            score += 0.30
            f.append({"code": "provider_collusion_fanout",
                      "detail": f"provider appears on claims from "
                                f"{len(prov_claimants)} other claimants",
                      "weight": 0.30})
    loc, day = payload.get("location"), payload.get("incident_date")
    if loc and day:
        clustered = {c.get("claimant_id") for c in claims
                     if c.get("location") == loc
                     and c.get("incident_date") == day
                     and c.get("claimant_id") != me}
        if len(clustered) >= 2:
            score += 0.35
            f.append({"code": "staged_accident_cluster",
                      "detail": f"{len(clustered)} other claimants report an "
                                "incident at the same place and date",
                      "weight": 0.35})
    delay = payload.get("documentation_delay_days")
    if delay is not None and int(delay) >= 60:
        score += 0.10
        f.append({"code": "late_documentation",
                  "detail": f"supporting documents arrived {int(delay)}d "
                            "after the claim",
                  "weight": 0.10})
    upcode = payload.get("upcoding_index")
    if upcode is not None and float(upcode) >= 0.7:
        score += 0.25
        f.append({"code": "upcoding",
                  "detail": f"procedure-mix anomaly index "
                            f"{float(upcode):.2f} vs specialty baseline",
                  "weight": 0.25})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no claims history — cluster/collusion signals "
                            "skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 17. Telco fraud — subscription fraud, IRSF/SIM-box, Wangiri
# ---------------------------------------------------------------------------

def telco(payload: dict[str, Any], history: list[dict],
          now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the line/account event. History: call/usage events
    {type, destination_tier, duration_s, imei}."""
    f: list[dict] = []
    score = 0.05
    if payload.get("kyc_mismatch"):
        score += 0.30
        f.append({"code": "sim_registration_mismatch",
                  "detail": "SIM registration identity does not match the "
                            "subscriber (subscription fraud)",
                  "weight": 0.30})
    if payload.get("no_payment_history") \
            and payload.get("immediate_premium_usage"):
        score += 0.30
        f.append({"code": "no_history_premium_usage",
                  "detail": "new line with no payment history immediately "
                            "running premium usage — subscription fraud",
                  "weight": 0.30})
    calls = [e["payload"] for e in _window(history, 1, now)
             if e.get("payload", {}).get("type") == "call"]
    intl_premium = [c for c in calls
                    if c.get("destination_tier") == "intl_premium"]
    if len(intl_premium) >= TELCO_IRSF_CALLS_24H:
        score += 0.35
        f.append({"code": "irsf_premium_burst",
                  "detail": f"{len(intl_premium)} international premium-rate "
                            "calls in 24h (IRSF/SIM-box pattern)",
                  "weight": 0.35})
    conc = payload.get("concurrent_calls")
    if conc is not None and int(conc) >= 8:
        score += 0.25
        f.append({"code": "concurrent_call_farm",
                  "detail": f"{int(conc)} concurrent calls — beyond handset "
                            "capability (SIM box)",
                  "weight": 0.25})
    imeis = {p.get("imei") for p in
             (e["payload"] for e in _window(history, 7, now)) if p.get("imei")}
    if len(imeis) >= 3:
        score += 0.20
        f.append({"code": "imei_churn",
                  "detail": f"line used from {len(imeis)} handsets in 7d",
                  "weight": 0.20})
    durations = [float(c.get("duration_s") or 0) for c in calls
                 if c.get("duration_s") is not None]
    if durations:
        short_ratio = sum(1 for d in durations if d < 5) / len(durations)
        cb = payload.get("callback_conversion")
        if short_ratio >= TELCO_WANGIRI_SHORT_RATIO and cb is not None \
                and float(cb) >= 0.3:
            score += 0.30
            f.append({"code": "wangiri_pattern",
                      "detail": f"{short_ratio:.0%} sub-5s calls with "
                                f"{float(cb):.0%} callback conversion "
                                "(one-ring scam)",
                      "weight": 0.30})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no call/usage history — IRSF/Wangiri signals "
                            "skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 18. Tax / VAT fraud — missing-trader & carousel
# ---------------------------------------------------------------------------

def tax_vat(payload: dict[str, Any], history: list[dict],
            now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the trader's current filing period. History: filing/transaction
    events for the entity. Carousel fraud lives in the CHAIN: rapid new
    entities, high throughput, refund claims, and suppliers who don't file."""
    f: list[dict] = []
    score = 0.05
    age = payload.get("entity_age_days")
    turnover = float(payload.get("period_turnover_ngn") or 0)
    if age is not None and int(age) < 180 \
            and turnover >= VAT_CAROUSEL_TURNOVER_NGN:
        score += 0.35
        f.append({"code": "new_entity_high_turnover",
                  "detail": f"entity {int(age)}d old with N{turnover:,.0f} "
                            "period turnover",
                  "weight": 0.35})
    zr = payload.get("zero_rated_share")
    if zr is not None and float(zr) >= 0.8:
        score += 0.20
        f.append({"code": "zero_rated_dominance",
                  "detail": f"{float(zr):.0%} zero-rated sales — refund-claim "
                            "shaping",
                  "weight": 0.20})
    gap = payload.get("input_output_mismatch_pct")
    if gap is not None and float(gap) >= 40:
        score += 0.30
        f.append({"code": "input_output_gap",
                  "detail": f"input-VAT claims exceed declared sales by "
                            f"{float(gap):.0f}%",
                  "weight": 0.30})
    if payload.get("supplier_chain_gap"):
        score += 0.30
        f.append({"code": "non_filer_in_chain",
                  "detail": "a supplier in the chain is itself a non-filer "
                            "(missing-trader link)",
                  "weight": 0.30})
    phoenix = payload.get("directors_shared_with_defunct")
    if phoenix is not None and int(phoenix) >= 2:
        score += 0.25
        f.append({"code": "phoenix_directors",
                  "detail": f"{int(phoenix)} directors shared with defunct/"
                            "struck-off entities",
                  "weight": 0.25})
    refunds = payload.get("refund_claim_velocity")
    if refunds is not None and int(refunds) >= 3:
        score += 0.15
        f.append({"code": "refund_velocity",
                  "detail": f"{int(refunds)} consecutive refund-claim "
                            "periods",
                  "weight": 0.15})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no filing history — chain signals skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 19. Romance / pig-butchering payment patterns
# ---------------------------------------------------------------------------

def romance_scam(payload: dict[str, Any], history: list[dict],
                 now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Transaction-behavioural signals ONLY. ETHICS CONTRACT: no age, gender,
    religion, ethnicity, or relationship-status attributes are read or
    inferred — the detector scores the money pattern (escalating remittances
    to a never-met counterparty ending in crypto), never the person. Guarded
    by the ml/bayesian FORBIDDEN_ATTRIBUTE_RE convention.

    History: outgoing transfers {direction, amount_ngn, counterparty}."""
    f: list[dict] = []
    score = 0.05
    sent = [float(e["payload"].get("amount_ngn") or 0)
            for e in history
            if e.get("payload", {}).get("direction") == "out"
            and e.get("payload", {}).get("counterparty")
            == payload.get("counterparty")]
    total = sum(sent)
    if len(sent) >= ROMANCE_MIN_TRANSFERS and total >= 500_000 \
            and all(b >= a for a, b in zip(sent, sent[1:])):
        score += 0.30
        f.append({"code": "escalating_remittances",
                  "detail": f"{len(sent)} transfers to one counterparty, "
                            f"monotonically increasing, N{total:,.0f} total",
                  "weight": 0.30})
    rel_age = payload.get("relationship_age_days")
    if rel_age is not None and int(rel_age) < 90 and total >= 1_000_000:
        score += 0.25
        f.append({"code": "young_relationship_large_sum",
                  "detail": f"N{total:,.0f} sent within {int(rel_age)}d of "
                            "first contact",
                  "weight": 0.25})
    if payload.get("counterparty_never_met"):
        score += 0.15
        f.append({"code": "never_met_counterparty",
                  "detail": "no shared-geo or co-presence evidence with the "
                            "counterparty, ever",
                  "weight": 0.15})
    if payload.get("crypto_offramp_destination"):
        score += 0.30
        f.append({"code": "crypto_offramp",
                  "detail": "funds terminate at a crypto on/off-ramp — "
                            "pig-butchering cash-out pattern",
                  "weight": 0.30})
    if payload.get("victim_draws_on_credit"):
        score += 0.20
        f.append({"code": "credit_funded_remittances",
                  "detail": "transfers funded by newly drawn credit — "
                            "victim exhausting borrowing capacity",
                  "weight": 0.20})
    mule_score = payload.get("counterparty_mule_score")
    if mule_score is not None and float(mule_score) >= REVIEW_MIN:
        score += 0.25
        f.append({"code": "counterparty_mule_like",
                  "detail": f"counterparty mule score "
                            f"{float(mule_score):.2f}",
                  "weight": 0.25})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no transfer history to this counterparty — "
                            "escalation signal skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 20. Ad fraud — click/install fraud, SDK spoofing
# ---------------------------------------------------------------------------

def ad_fraud(payload: dict[str, Any], history: list[dict],
             now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the install/conversion event. History: click events for the
    campaign {device_hash, click_to_install_s}."""
    f: list[dict] = []
    score = 0.05
    clicks = [e["payload"] for e in _window(history, 1, now)]
    ctits = sorted(float(c["click_to_install_s"]) for c in clicks
                   if c.get("click_to_install_s") is not None)
    if len(ctits) >= AD_MIN_CTIT_SAMPLES:
        median = ctits[len(ctits) // 2] if len(ctits) % 2 \
            else (ctits[len(ctits) // 2 - 1] + ctits[len(ctits) // 2]) / 2
        if median < AD_CTIT_MEDIAN_SECONDS:
            score += 0.35
            f.append({"code": "ctit_too_fast",
                      "detail": f"median click-to-install {median:.1f}s — "
                                "humans don't install that fast (bots)",
                      "weight": 0.35})
    dev = payload.get("device_hash")
    if dev:
        dev_clicks = [c for c in clicks if c.get("device_hash") == dev]
        if len(dev_clicks) >= 20:
            score += 0.25
            f.append({"code": "device_click_flood",
                      "detail": f"{len(dev_clicks)} clicks from one device "
                                "in 24h",
                      "weight": 0.25})
    if payload.get("device_fingerprint_inconsistent"):
        score += 0.30
        f.append({"code": "sdk_spoof",
                  "detail": "device fingerprint internally inconsistent "
                            "(OS/model/SDK mismatch) — spoofed install",
                  "weight": 0.30})
    if payload.get("emulator_signature"):
        score += 0.30
        f.append({"code": "emulator",
                  "detail": "emulator instrumentation signature present",
                  "weight": 0.30})
    if payload.get("ip_datacenter"):
        score += 0.20
        f.append({"code": "datacenter_ip",
                  "detail": "click originates from a datacenter ASN",
                  "weight": 0.20})
    rate = payload.get("install_to_action_rate")
    installs = payload.get("install_count")
    if rate is not None and installs is not None \
            and int(installs) >= 100 and float(rate) < 0.01:
        score += 0.25
        f.append({"code": "empty_conversions",
                  "detail": f"{int(installs)} installs, post-install action "
                            f"rate {float(rate):.3f} — installs don't behave "
                            "like users",
                  "weight": 0.25})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no click history — CTIT/velocity signals "
                            "skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


# ---------------------------------------------------------------------------
# 21. Card-present / ATM / cheque-kiting fraud
# ---------------------------------------------------------------------------

def card_atm(payload: dict[str, Any], history: list[dict],
             now: Optional[datetime] = None) -> tuple[float, str, list[dict]]:
    """Payload: the card/ATM/cheque event. History: prior card events
    {amount_ngn, atm_id}. Impossible-travel speed is computed by the caller
    (geo_enrich has the gazetteer); the detector consumes
    speed_kmh_since_last directly so all four language ports stay
    dependency-free."""
    f: list[dict] = []
    score = 0.05
    speed = payload.get("speed_kmh_since_last")
    if speed is not None and float(speed) >= CARD_IMPOSSIBLE_SPEED_KMH:
        score += 0.45
        f.append({"code": "impossible_travel",
                  "detail": f"implied speed {float(speed):,.0f} km/h since "
                            "the last card event — card is in two places",
                  "weight": 0.45})
    recent = _window(history, 1, now)
    small = [e for e in recent
             if 0 < float(e.get("payload", {}).get("amount_ngn") or 0)
             <= 5_000]
    if len(small) >= 4:
        score += 0.35
        f.append({"code": "card_testing",
                  "detail": f"{len(small)} micro-amount authorizations in "
                            "24h — card-testing pattern",
                  "weight": 0.35})
    atm_reports = payload.get("atm_fraud_reports_7d")
    if atm_reports is not None and int(atm_reports) >= 3:
        score += 0.30
        f.append({"code": "skimming_cluster_atm",
                  "detail": f"{int(atm_reports)} fraud reports from other "
                            "cards after using this ATM in 7d",
                  "weight": 0.30})
    pin_gap = payload.get("pin_change_then_withdrawal_hours")
    if pin_gap is not None and float(pin_gap) < 2:
        score += 0.25
        f.append({"code": "pin_change_cashout",
                  "detail": f"withdrawal {float(pin_gap):.1f}h after a PIN "
                            "change — takeover cash-out",
                  "weight": 0.25})
    if payload.get("fallback_chip_to_magstripe"):
        score += 0.15
        f.append({"code": "magstripe_fallback",
                  "detail": "chip-capable card fell back to magstripe — "
                            "cloned-card pattern",
                  "weight": 0.15})
    kite_gap = payload.get("deposit_withdraw_gap_hours")
    if kite_gap is not None and float(kite_gap) < 24 \
            and payload.get("deposit_unverified"):
        score += 0.30
        f.append({"code": "cheque_kiting",
                  "detail": "withdrawal against an unverified deposit within "
                            f"{float(kite_gap):.0f}h — kiting window",
                  "weight": 0.30})
    if not history:
        f.append({"code": "history_unavailable",
                  "detail": "no card history — velocity signals skipped",
                  "weight": 0.0})
    return _cap(score), _verdict(_cap(score)), f


DETECTORS = {
    "app_scam": app_scam,
    "mule": mule,
    "agent": agent,
    "loan_stacking": loan_stacking,
    "issuance": issuance,
    "channel": channel,
    "ghost_payroll": ghost_payroll,
    "subsidy": subsidy,
    "behavioral": behavioral,
    "bec": bec,
    "bust_out": bust_out,
    "synthetic_identity": synthetic_identity,
    "procurement": procurement,
    "promo_abuse": promo_abuse,
    "tbml": tbml,
    "insurance_claim": insurance_claim,
    "telco": telco,
    "tax_vat": tax_vat,
    "romance_scam": romance_scam,
    "ad_fraud": ad_fraud,
    "card_atm": card_atm,
}

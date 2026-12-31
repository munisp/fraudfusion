/**
 * Fraud signal detectors — TypeScript port.
 *
 * Line-for-line port of services/python/fraud-signals/detectors.py. All four
 * language ports (Python, TypeScript, Go, Rust) are pinned to the same parity
 * contract: services/python/fraud-signals/fixtures/detector_cases.json.
 * Any threshold change must land in all ports and regenerate the fixture.
 */

export const BLOCK_MIN = 0.70;
export const REVIEW_MIN = 0.35;

export const STRUCTURING_BELOW_NGN = 50_000;
export const AGENT_VELOCITY_SPIKE = 3.0;
export const LOAN_STACKING_LENDERS = 3;
export const LOAN_STACKING_WINDOW_DAYS = 14;
export const MULE_PASS_THROUGH_MIN = 0.85;
export const MULE_FAN_IN_MIN = 5;
export const GHOST_SHARED_ACCOUNT_MIN = 2;
export const ISSUANCE_OFFICER_Z = 3.0;
export const SUBSIDY_MAX_NGN_PER_HECTARE = 150_000;
export const MULE_HIGH_RISK_FAN_IN_MIN = 3;
export const ISSUANCE_BENEFICIARY_BURST_MIN = 3;
export const HIGH_VALUE_SINGLE_APPROVAL_NGN = 10_000_000;
export const SIM_STEPUP_WINDOW_HOURS = 168;
export const SIM_STEPUP_AMOUNT_MIN_NGN = 100_000;
export const POST_SWAP_CUMULATIVE_MIN_NGN = 250_000;
export const BEHAVIORAL_Z_REVIEW = 3.0;
export const BEHAVIORAL_Z_BLOCK = 4.5;
export const BEHAVIORAL_MIN_BASELINE = 10;
export const BEC_CHANGE_TO_PAY_HOURS = 72;
export const BUSTOUT_UTILIZATION_PCT = 95.0;
export const BUSTOUT_UTIL_SLOPE_3M = 20.0;
export const BUSTOUT_INQUIRIES_90D = 4;
export const BUSTOUT_MIN_SNAPSHOTS = 6;
export const SYNTH_CREDIT_VELOCITY_FIRST_YEAR = 6;
export const PROCUREMENT_SPLIT_MIN = 3;
export const PROMO_DEVICE_REDEMPTIONS = 3;
export const TBML_BENCHMARK_DEVIATION_PCT = 25.0;
export const INSURANCE_PROVIDER_FANOUT = 5;
export const TELCO_IRSF_CALLS_24H = 50;
export const TELCO_WANGIRI_SHORT_RATIO = 0.9;
export const VAT_CAROUSEL_TURNOVER_NGN = 50_000_000;
export const ROMANCE_MIN_TRANSFERS = 4;
export const AD_CTIT_MEDIAN_SECONDS = 5.0;
export const AD_MIN_CTIT_SAMPLES = 10;
export const CARD_IMPOSSIBLE_SPEED_KMH = 900.0;

export type Payload = Record<string, unknown>;
export interface HistoryEvent { payload: Payload; created_at: string }
export interface Factor { code: string; detail: string; weight: number }
export type Verdict = "block" | "review" | "clear";
export interface Result { score: number; verdict: Verdict; factors: Factor[] }

function verdictOf(score: number): Verdict {
  return score >= BLOCK_MIN ? "block" : score >= REVIEW_MIN ? "review" : "clear";
}

function cap(score: number): number {
  return Math.round(Math.min(score, 1.0) * 1000) / 1000;
}

function result(score: number, factors: Factor[]): Result {
  const s = cap(score);
  return { score: s, verdict: verdictOf(s), factors };
}

function num(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function windowDays(events: HistoryEvent[], days: number, now?: Date): HistoryEvent[] {
  const ref = now ?? new Date();
  const cutoff = ref.getTime() - days * 86_400_000;
  return events.filter((e) => {
    const t = Date.parse(e.created_at);
    return Number.isNaN(t) || t >= cutoff;
  });
}

/** 1. Authorized-push-payment / social-engineering scam. */
export function appScam(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  if (payload.payee_is_new) {
    score += 0.20;
    f.push({ code: "new_payee", detail: "first-ever transfer to this payee", weight: 0.20 });
  }
  const hours = num(payload.payee_age_hours);
  if (hours !== null && hours < 1) {
    score += 0.15;
    f.push({ code: "payee_just_added", detail: "payee added <1h before transfer", weight: 0.15 });
  }
  const avg = num(payload.customer_avg_amount);
  const amount = num(payload.amount_ngn) ?? 0;
  if (avg && amount > 8 * avg) {
    score += 0.20;
    f.push({ code: "amount_outlier", detail: `amount ${amount} >8x customer average`, weight: 0.20 });
  }
  const session = num(payload.session_seconds);
  if (session !== null && session < 45) {
    score += 0.15;
    f.push({ code: "rushed_session", detail: "transfer completed in <45s — coercion pattern", weight: 0.15 });
  }
  if (payload.device_is_new) {
    score += 0.10;
    f.push({ code: "new_device", detail: "unrecognised device", weight: 0.10 });
  }
  const mule = num(payload.payee_mule_score);
  if (mule !== null && mule >= REVIEW_MIN) {
    score += 0.25;
    f.push({ code: "payee_mule_like", detail: `payee mule score ${mule}`, weight: 0.25 });
  }
  if (history.length === 0 && avg === null) {
    f.push({ code: "history_unavailable", detail: "no spending history supplied — amount-outlier signal skipped", weight: 0 });
  }
  return result(score, f);
}

/** 2. Money-mule account behaviour. */
export function mule(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const txs = windowDays(history, 7, now).map((e) => e.payload);
  const incoming = txs.filter((t) => t.direction === "in");
  const outgoing = txs.filter((t) => t.direction === "out");
  const inSum = incoming.reduce((a, t) => a + (num(t.amount_ngn) ?? 0), 0);
  const outSum = outgoing.reduce((a, t) => a + (num(t.amount_ngn) ?? 0), 0);
  if (inSum > 0 && outSum / inSum >= MULE_PASS_THROUGH_MIN) {
    score += 0.35;
    f.push({ code: "pass_through", detail: `${Math.round((outSum / inSum) * 100)}% of inbound funds forwarded within the window`, weight: 0.35 });
  }
  const senders = new Set(incoming.map((t) => t.counterparty).filter(Boolean));
  if (senders.size >= MULE_FAN_IN_MIN) {
    score += 0.25;
    f.push({ code: "fan_in", detail: `${senders.size} distinct senders in 7d`, weight: 0.25 });
  }
  const risky = new Set(incoming.filter((t) => t.counterparty && (num(t.counterparty_risk) ?? 0) >= REVIEW_MIN).map((t) => t.counterparty));
  if (risky.size >= MULE_HIGH_RISK_FAN_IN_MIN) {
    score += 0.30;
    f.push({ code: "high_risk_fan_in", detail: `${risky.size} distinct senders with elevated own-risk scores`, weight: 0.30 });
  }
  const dormant = num(payload.dormant_days_before);
  if (dormant !== null && dormant >= 90 && txs.length > 0) {
    score += 0.20;
    f.push({ code: "dormancy_burst", detail: `${dormant}d dormant, sudden activity`, weight: 0.20 });
  }
  const shared = num(payload.shared_device_accounts);
  if (shared !== null && shared >= 3) {
    score += 0.20;
    f.push({ code: "shared_device_cluster", detail: `device shared with ${shared} accounts`, weight: 0.20 });
  }
  if (txs.length === 0) {
    f.push({ code: "history_unavailable", detail: "no recent transfer events — behavioural signals skipped", weight: 0 });
  }
  return result(score, f);
}

/** 3. Agent-banking / mobile-money agent fraud. */
export function agent(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const txs = windowDays(history, 1, now).map((e) => e.payload);
  const baseline = num(payload.baseline_tx_per_day) ?? 0;
  if (baseline > 0 && txs.length > AGENT_VELOCITY_SPIKE * baseline) {
    score += 0.25;
    f.push({ code: "velocity_spike", detail: `${txs.length} tx today vs ${baseline} baseline`, weight: 0.25 });
  }
  const near = txs.filter((t) => t.type === "cash_out")
    .map((t) => num(t.amount_ngn) ?? 0)
    .filter((a) => a >= STRUCTURING_BELOW_NGN * 0.9 && a < STRUCTURING_BELOW_NGN);
  if (near.length >= 3) {
    score += 0.35;
    f.push({ code: "structuring", detail: `${near.length} cash-outs clustered just below N${STRUCTURING_BELOW_NGN}`, weight: 0.35 });
  }
  const dist = num(payload.distance_from_registered_km);
  if (dist !== null && dist > 5) {
    score += 0.20;
    f.push({ code: "off_location", detail: `operating ${dist}km from registered location`, weight: 0.20 });
  }
  const floatMismatch = num(payload.float_mismatch_ngn);
  if (floatMismatch !== null && Math.abs(floatMismatch) > 100_000) {
    score += 0.25;
    f.push({ code: "float_diversion", detail: `float/ledger mismatch N${floatMismatch}`, weight: 0.25 });
  }
  if (txs.length === 0 && baseline === 0) {
    f.push({ code: "history_unavailable", detail: "no agent activity history — velocity/structuring skipped", weight: 0 });
  }
  return result(score, f);
}

/** 4. Cross-lender loan stacking / bust-out. */
export function loanStacking(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const apps = windowDays(history, LOAN_STACKING_WINDOW_DAYS, now).map((e) => e.payload);
  const lenders = new Set(apps.map((a) => a.lender_id).filter(Boolean));
  if (lenders.size >= LOAN_STACKING_LENDERS) {
    score += 0.40;
    f.push({ code: "multi_lender_stack", detail: `applications at ${lenders.size} lenders in ${LOAN_STACKING_WINDOW_DAYS}d`, weight: 0.40 });
  }
  if (payload.first_payment_default) {
    score += 0.35;
    f.push({ code: "first_payment_default", detail: "prior loan defaulted on first payment (bust-out signal)", weight: 0.35 });
  }
  if (payload.thin_file) {
    score += 0.10;
    f.push({ code: "thin_file", detail: "no credit history — synthetic-identity risk", weight: 0.10 });
  }
  const docScore = num(payload.document_authenticity_score);
  if (docScore !== null && docScore >= 50) {
    score += 0.25;
    f.push({ code: "forged_income_docs", detail: `document engine authenticity score ${docScore} (forgery suspected)`, weight: 0.25 });
  }
  return result(score, f);
}

/** 5. Insider-issued GENUINE documents (registry issuance anomaly). */
export function issuance(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const officerToday = windowDays(history, 1, now).length;
  const peerMean = num(payload.peer_officer_mean_per_day);
  const peerStd = num(payload.peer_officer_std_per_day);
  if (peerMean !== null && peerStd) {
    const z = (officerToday - peerMean) / Math.max(peerStd, 0.1);
    if (z >= ISSUANCE_OFFICER_Z) {
      score += 0.35;
      f.push({ code: "officer_velocity_outlier", detail: `officer issued ${officerToday} today (z=${z.toFixed(1)} vs peers)`, weight: 0.35 });
    }
  }
  const hour = num(payload.issued_hour_local);
  if (hour !== null && (hour < 6 || hour >= 22)) {
    score += 0.15;
    f.push({ code: "after_hours_issuance", detail: `issued at ${hour}:00 local`, weight: 0.15 });
  }
  if (payload.sequence_gap) {
    score += 0.20;
    f.push({ code: "certificate_sequence_gap", detail: "certificate number falls in a skipped sequence block", weight: 0.20 });
  }
  if (payload.registry_survey_mismatch) {
    score += 0.30;
    f.push({ code: "registry_survey_mismatch", detail: "registry record's survey hash != physical survey plan", weight: 0.30 });
  }
  const burst = num(payload.beneficiary_certificates_30d);
  if (burst !== null && burst >= ISSUANCE_BENEFICIARY_BURST_MIN) {
    score += 0.25;
    f.push({ code: "beneficiary_issuance_burst", detail: `beneficiary received ${burst} certificates in 30d`, weight: 0.25 });
  }
  const value = num(payload.certificate_value_ngn) ?? 0;
  if (value >= HIGH_VALUE_SINGLE_APPROVAL_NGN && (num(payload.approvals) ?? 1) < 2) {
    score += 0.20;
    f.push({ code: "high_value_single_approval", detail: "high-value certificate approved by a single officer — four-eyes required", weight: 0.20 });
  }
  if (history.length === 0 && peerMean === null) {
    f.push({ code: "history_unavailable", detail: "no officer issuance baseline — velocity signal skipped", weight: 0 });
  }
  return result(score, f);
}

/** 6. USSD / feature-phone channel fraud. */
export function channel(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const simHours = num(payload.sim_change_hours);
  if (payload.channel === "ussd" && simHours !== null && simHours < 24) {
    score += 0.40;
    f.push({ code: "ussd_after_sim_change", detail: "USSD session <24h after SIM swap/change", weight: 0.40 });
  }
  const chanAmount = num(payload.amount_ngn) ?? 0;
  if (simHours !== null && simHours >= 24 && simHours < SIM_STEPUP_WINDOW_HOURS && chanAmount >= SIM_STEPUP_AMOUNT_MIN_NGN) {
    score += 0.30;
    f.push({ code: "sim_age_high_value_stepup", detail: `high-value transaction ${simHours}h after SIM change (step-up window ${SIM_STEPUP_WINDOW_HOURS}h)`, weight: 0.30 });
  }
  if (simHours !== null && simHours < SIM_STEPUP_WINDOW_HOURS) {
    const cutoff = (now ?? new Date()).getTime() - simHours * 3_600_000;
    const postSwap = history.reduce((a, e) => {
      const t = Date.parse(e.created_at);
      return a + ((Number.isNaN(t) || t >= cutoff) ? (num(e.payload.amount_ngn) ?? 0) : 0);
    }, 0);
    const total = postSwap + chanAmount;
    if (total >= POST_SWAP_CUMULATIVE_MIN_NGN) {
      score += 0.25;
      f.push({ code: "post_swap_cumulative_stepup", detail: `N${total} moved within ${simHours}h of SIM change (cumulative step-up)`, weight: 0.25 });
    }
  }
  if (payload.imei_is_new && chanAmount > 100_000) {
    score += 0.25;
    f.push({ code: "new_imei_high_value", detail: "high-value transaction from an unrecognised handset", weight: 0.25 });
  }
  if (payload.alert_integrity_fail) {
    score += 0.35;
    f.push({ code: "bank_alert_integrity_fail", detail: "SMS alert failed authenticity check — fake-alert pattern", weight: 0.35 });
  }
  const tenure = num(payload.phone_tenure_days);
  if (tenure !== null && tenure < 30) {
    score += 0.15;
    f.push({ code: "low_phone_tenure", detail: `number tenure ${tenure}d`, weight: 0.15 });
  }
  return result(score, f);
}

/** 7. Ghost workers / benefit diversion. */
export function ghostPayroll(payload: Payload, history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const rows = history.map((e) => e.payload);
  const account = payload.bank_account_hash;
  if (account) {
    const sharing = new Set(rows.filter((r) => r.bank_account_hash === account && r.employee_id !== payload.employee_id).map((r) => r.employee_id));
    if (sharing.size >= GHOST_SHARED_ACCOUNT_MIN - 1 && sharing.size > 0) {
      score += 0.40;
      f.push({ code: "shared_salary_account", detail: `salary account shared with ${sharing.size} other 'employees'`, weight: 0.40 });
    }
  }
  const nid = payload.identity_hash;
  if (nid) {
    const dupes = new Set(rows.filter((r) => r.identity_hash === nid && r.employee_id !== payload.employee_id).map((r) => r.employee_id));
    if (dupes.size > 0) {
      score += 0.45;
      f.push({ code: "duplicate_identity", detail: `identity hash appears under ${dupes.size} other payroll ids`, weight: 0.45 });
    }
  }
  if (payload.account_dormant_except_salary) {
    score += 0.15;
    f.push({ code: "salary_only_account", detail: "account shows salary credits but no living-pattern spend", weight: 0.15 });
  }
  if (payload.deceased_registry_hit) {
    score += 0.65;
    f.push({ code: "deceased_registry_hit", detail: "identity matched a death registry record", weight: 0.65 });
  }
  return result(score, f);
}

/** 8. Agricultural subsidy / phantom-farmer fraud. */
export function subsidy(payload: Payload, history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const hectares = num(payload.farm_hectares) ?? 0;
  const claim = num(payload.claim_ngn) ?? 0;
  if (hectares > 0 && claim / hectares > SUBSIDY_MAX_NGN_PER_HECTARE) {
    score += 0.30;
    f.push({ code: "implausible_claim_ratio", detail: `N${Math.round(claim / hectares)}/ha claimed (ceiling N${SUBSIDY_MAX_NGN_PER_HECTARE})`, weight: 0.30 });
  }
  if (payload.farm_geocode_outside_lga) {
    score += 0.25;
    f.push({ code: "farm_outside_lga", detail: "farm geolocation falls outside the registered LGA", weight: 0.25 });
  }
  const rows = history.map((e) => e.payload);
  const nid = payload.identity_hash;
  if (nid) {
    const dupes = new Set(rows.filter((r) => r.identity_hash === nid && r.claim_id !== payload.claim_id).map((r) => r.claim_id));
    if (dupes.size > 0) {
      score += 0.35;
      f.push({ code: "duplicate_claimant", detail: `identity appears on ${dupes.size} other claims`, weight: 0.35 });
    }
  }
  if (payload.no_field_activity_evidence) {
    score += 0.20;
    f.push({ code: "no_field_activity", detail: "no planting/input-purchase evidence for the claimed acreage", weight: 0.20 });
  }
  return result(score, f);
}

export type DetectorName =
  | "app_scam" | "mule" | "agent" | "loan_stacking"
  | "issuance" | "channel" | "ghost_payroll" | "subsidy" | "behavioral"
  | "bec" | "bust_out" | "synthetic_identity" | "procurement"
  | "promo_abuse" | "tbml" | "insurance_claim" | "telco"
  | "tax_vat" | "romance_scam" | "ad_fraud" | "card_atm";

export const DETECTORS: Record<DetectorName, (p: Payload, h: HistoryEvent[], now?: Date) => Result> = {
  app_scam: appScam,
  mule,
  agent,
  loan_stacking: loanStacking,
  issuance,
  channel,
  ghost_payroll: ghostPayroll,
  subsidy,
  behavioral,
  bec,
  bust_out: bustOut,
  synthetic_identity: syntheticIdentity,
  procurement,
  promo_abuse: promoAbuse,
  tbml,
  insurance_claim: insuranceClaim,
  telco,
  tax_vat: taxVat,
  romance_scam: romanceScam,
  ad_fraud: adFraud,
  card_atm: cardAtm,
};

/** 9. Behavioral baseline anomaly (lightweight, dependency-free z-scores). */
export function behavioral(payload: Payload, history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const metrics = Object.keys(payload).filter((k) => {
    const v = payload[k];
    return typeof v === "number" && Number.isFinite(v);
  }).sort();
  if (metrics.length === 0) {
    f.push({ code: "history_unavailable", detail: "no numeric metrics in payload — behavioral scoring skipped", weight: 0 });
    return result(score, f);
  }
  let fired = 0;
  for (const metric of metrics) {
    const values = history
      .map((e) => e.payload[metric])
      .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
    if (values.length < BEHAVIORAL_MIN_BASELINE) continue;
    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    const variance = values.reduce((a, b) => a + (b - mean) ** 2, 0) / values.length;
    const std = Math.max(Math.sqrt(variance), mean * 0.01, 1e-9);
    const z = Math.abs((payload[metric] as number) - mean) / std;
    if (z >= BEHAVIORAL_Z_BLOCK) {
      score += 0.35;
      fired += 1;
      f.push({ code: "behavioral_outlier_block", detail: `${metric} z=${z.toFixed(1)} vs subject baseline (mean ${mean}, n=${values.length})`, weight: 0.35 });
    } else if (z >= BEHAVIORAL_Z_REVIEW) {
      score += 0.20;
      fired += 1;
      f.push({ code: "behavioral_outlier_review", detail: `${metric} z=${z.toFixed(1)} vs subject baseline (mean ${mean}, n=${values.length})`, weight: 0.20 });
    }
  }
  if (fired === 0 && !metrics.some((m) =>
    history.filter((e) => typeof e.payload[m] === "number").length >= BEHAVIORAL_MIN_BASELINE)) {
    f.push({ code: "history_unavailable", detail: `fewer than ${BEHAVIORAL_MIN_BASELINE} baseline points per metric — behavioral scoring skipped`, weight: 0 });
  }
  return result(score, f);
}

/* ---------------------------------------------------------------------------
 * Round 29 detectors — fraud-type coverage gap closure. Line-for-line ports
 * of services/python/fraud-signals/detectors.py sections 10-21. Parity
 * contract: fixtures/detector_cases.json (score, verdict, factor codes).
 * ------------------------------------------------------------------------- */

/** 10. Business email compromise / invoice redirection. */
export function bec(payload: Payload, history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  if (payload.payee_account_changed_recently) {
    score += 0.35;
    f.push({ code: "beneficiary_account_changed", detail: "beneficiary bank details changed on an existing counterparty", weight: 0.35 });
    const gap = num(payload.account_change_to_payment_hours);
    if (gap !== null && gap < BEC_CHANGE_TO_PAY_HOURS) {
      score += 0.20;
      f.push({ code: "change_then_pay_window", detail: `payment ${gap}h after the account change`, weight: 0.20 });
    }
  }
  const dist = num(payload.sender_domain_distance);
  if (dist !== null && dist >= 1 && dist <= 2) {
    score += 0.30;
    f.push({ code: "lookalike_domain", detail: `sender domain edit distance ${dist} from the known counterparty domain`, weight: 0.30 });
  }
  if (payload.reply_to_differs) {
    score += 0.25;
    f.push({ code: "reply_to_mismatch", detail: "Reply-To differs from the From domain", weight: 0.25 });
  }
  if (payload.urgency_language) {
    score += 0.10;
    f.push({ code: "urgency_pressure", detail: "message pressures immediate/off-process payment", weight: 0.10 });
  }
  const avg = num(payload.invoice_avg_amount);
  const amount = num(payload.amount_ngn) ?? 0;
  if (avg && amount > 2 * avg) {
    score += 0.15;
    f.push({ code: "invoice_amount_outlier", detail: `amount ${amount} >2x this counterparty's invoice average`, weight: 0.15 });
  }
  if (payload.invoice_ref_breaks_series) {
    score += 0.15;
    f.push({ code: "invoice_ref_breaks_series", detail: "invoice reference breaks the counterparty's numbering series", weight: 0.15 });
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no prior invoice history for this counterparty — invoice-series signal skipped", weight: 0 });
  }
  return result(score, f);
}

/** 11. First-party credit bust-out (longitudinal). */
export function bustOut(payload: Payload, history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const snaps = history.map((e) => e.payload).filter((p) => typeof p.utilization_pct === "number");
  const util = num(payload.utilization_pct);
  const tenure = num(payload.tenure_months);
  if (util !== null && util >= BUSTOUT_UTILIZATION_PCT && tenure !== null && tenure <= 24) {
    score += 0.30;
    f.push({ code: "maxed_early_tenure", detail: `utilization ${util}% at ${tenure} months tenure`, weight: 0.30 });
  }
  const slope = num(payload.utilization_slope_3m);
  if (slope !== null && slope >= BUSTOUT_UTIL_SLOPE_3M) {
    score += 0.25;
    f.push({ code: "utilization_ramp", detail: `utilization climbing ${slope} pts/month over 3m`, weight: 0.25 });
  }
  const inq = num(payload.new_credit_inquiries_90d);
  if (inq !== null && inq >= BUSTOUT_INQUIRIES_90D) {
    score += 0.20;
    f.push({ code: "credit_inquiry_burst", detail: `${inq} credit inquiries in 90d`, weight: 0.20 });
  }
  if (payload.on_time_streak_broken && snaps.length >= 12) {
    score += 0.20;
    f.push({ code: "payment_streak_broken", detail: "first missed payment after a long clean streak", weight: 0.20 });
  }
  const minPay = num(payload.min_payment_only_streak);
  if (minPay !== null && minPay >= 3) {
    score += 0.15;
    f.push({ code: "minimum_payment_only", detail: "minimum-only payments 3+ consecutive months", weight: 0.15 });
  }
  const ratio = num(payload.outstanding_vs_annual_income);
  if (ratio !== null && ratio >= 2.0) {
    score += 0.15;
    f.push({ code: "exposure_vs_income", detail: `outstanding ${ratio}x annual income`, weight: 0.15 });
  }
  if (payload.cash_advance_spike) {
    score += 0.10;
    f.push({ code: "cash_advance_spike", detail: "cash advances spiked", weight: 0.10 });
  }
  if (snaps.length < BUSTOUT_MIN_SNAPSHOTS) {
    f.push({ code: "history_unavailable", detail: `fewer than ${BUSTOUT_MIN_SNAPSHOTS} monthly credit snapshots`, weight: 0 });
  }
  return result(score, f);
}

/** 12. Synthetic identity (fabricated, not stolen). */
export function syntheticIdentity(payload: Payload, _history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const creditAge = num(payload.credit_file_age_days);
  const idAge = num(payload.id_issue_days);
  if (creditAge !== null && idAge !== null && creditAge < 365 && idAge < 365) {
    score += 0.25;
    f.push({ code: "all_attributes_fresh", detail: `ID issued ${idAge}d ago, credit file ${creditAge}d old`, weight: 0.25 });
  }
  const piggy = num(payload.piggyback_accounts);
  if (piggy !== null && piggy >= 2) {
    score += 0.30;
    f.push({ code: "piggybacking", detail: `authorized-user on ${piggy} unrelated accounts`, weight: 0.30 });
  }
  const vel = num(payload.credit_velocity_first_year);
  if (vel !== null && vel >= SYNTH_CREDIT_VELOCITY_FIRST_YEAR) {
    score += 0.20;
    f.push({ code: "first_year_credit_velocity", detail: `${vel} tradelines in the file's first year`, weight: 0.20 });
  }
  const addr = num(payload.address_count_24m);
  if (addr !== null && addr >= 4) {
    score += 0.15;
    f.push({ code: "address_hopping", detail: `${addr} addresses in 24m`, weight: 0.15 });
  }
  const phone = num(payload.phone_tenure_days);
  if (phone !== null && phone < 180) {
    score += 0.10;
    f.push({ code: "young_phone", detail: `phone tenure ${phone}d`, weight: 0.10 });
  }
  if (payload.no_digital_footprint) {
    score += 0.15;
    f.push({ code: "no_digital_footprint", detail: "no utility, payroll, or device history anywhere", weight: 0.15 });
  }
  const anomaly = num(payload.identity_embedder_anomaly);
  if (anomaly !== null && anomaly >= 0.7) {
    score += 0.25;
    f.push({ code: "identity_embedding_anomaly", detail: `identity-embedder anomaly ${anomaly}`, weight: 0.25 });
  }
  if (payload.id_issue_before_birth) {
    score += 0.65;
    f.push({ code: "impossible_document_dates", detail: "identity document issued before the holder's date of birth", weight: 0.65 });
  }
  return result(score, f);
}

/** 13. Procurement — ghost vendors, bid rotation, split purchases. */
export function procurement(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  if (payload.vendor_bank_matches_employee) {
    score += 0.65;
    f.push({ code: "ghost_vendor", detail: "vendor's bank account matches an employee's", weight: 0.65 });
  }
  const vage = num(payload.vendor_age_days);
  const value = num(payload.contract_value_ngn) ?? 0;
  if (vage !== null && vage < 90 && value >= 1_000_000) {
    score += 0.25;
    f.push({ code: "young_vendor_big_contract", detail: `vendor registered ${vage}d ago, contract ${value}`, weight: 0.25 });
  }
  if (payload.single_bid_contract) {
    score += 0.20;
    f.push({ code: "single_bid", detail: "competitive-tender contract awarded on a single bid", weight: 0.20 });
  }
  const rot = num(payload.bid_rotation_index);
  if (rot !== null && rot >= 0.6) {
    score += 0.30;
    f.push({ code: "bid_rotation", detail: `bid-rotation index ${rot}`, weight: 0.30 });
  }
  const dev = num(payload.invoice_vs_peer_median_pct);
  if (dev !== null && dev >= 30) {
    score += 0.20;
    f.push({ code: "price_inflation", detail: `invoice ${dev}% above peer median`, weight: 0.20 });
  }
  const threshold = num(payload.approval_threshold_ngn);
  if (threshold) {
    const trimmed = windowDays(history, 30, now)
      .map((e) => num(e.payload.amount_ngn) ?? 0)
      .filter((a) => a >= 0.8 * threshold && a < threshold);
    if (value >= 0.8 * threshold && value < threshold) trimmed.push(value);
    if (trimmed.length >= PROCUREMENT_SPLIT_MIN) {
      score += 0.30;
      f.push({ code: "split_purchase", detail: `${trimmed.length} purchases in 30d trimmed under the approval threshold`, weight: 0.30 });
    }
  }
  const conc = num(payload.officer_vendor_repeat_concentration);
  if (conc !== null && conc >= 0.8) {
    score += 0.15;
    f.push({ code: "officer_vendor_capture", detail: `${conc} of this officer's spend goes to one vendor`, weight: 0.15 });
  }
  if (history.length === 0 && !threshold) {
    f.push({ code: "history_unavailable", detail: "no procurement history / approval threshold — split-purchase signal skipped", weight: 0 });
  }
  return result(score, f);
}

/** 14. Promo / referral / bonus abuse. */
export function promoAbuse(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const promo = payload.promo_id;
  const redemptions = history.map((e) => e.payload)
    .filter((p) => !promo || p.promo_id === promo);
  const me = payload.account_id;
  const dev = payload.device_hash;
  if (dev) {
    const devAccounts = new Set(redemptions.filter((r) => r.device_hash === dev && r.account_id !== me).map((r) => r.account_id));
    if (devAccounts.size >= PROMO_DEVICE_REDEMPTIONS - 1) {
      score += 0.35;
      f.push({ code: "device_farm", detail: `device already redeemed this promo for ${devAccounts.size} other accounts`, weight: 0.35 });
    }
  }
  const inst = payload.instrument_hash;
  if (inst) {
    const instAccounts = new Set(redemptions.filter((r) => r.instrument_hash === inst && r.account_id !== me).map((r) => r.account_id));
    if (instAccounts.size >= PROMO_DEVICE_REDEMPTIONS - 1) {
      score += 0.30;
      f.push({ code: "instrument_farm", detail: `funding instrument shared with ${instAccounts.size} other redeemers`, weight: 0.30 });
    }
  }
  const ageH = num(payload.account_age_hours);
  if (ageH !== null && ageH < 24) {
    score += 0.20;
    f.push({ code: "brand_new_account", detail: `account opened ${ageH}h before redeeming`, weight: 0.20 });
  }
  const mine24h = windowDays(history, 1, now).filter((e) => e.payload.account_id === me);
  if (mine24h.length >= 5) {
    score += 0.20;
    f.push({ code: "redeem_velocity", detail: `${mine24h.length} redemptions by this account in 24h`, weight: 0.20 });
  }
  if (payload.referral_cycle) {
    score += 0.30;
    f.push({ code: "referral_cycle", detail: "referral chain cycles back", weight: 0.30 });
  }
  if (payload.no_organic_activity) {
    score += 0.15;
    f.push({ code: "no_organic_activity", detail: "account has never transacted outside promo redemptions", weight: 0.15 });
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no promo redemption history — ring signals skipped", weight: 0 });
  }
  return result(score, f);
}

/** 15. Trade-based money laundering. */
export function tbml(payload: Payload, history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const dev = num(payload.invoice_vs_benchmark_pct);
  if (dev !== null && Math.abs(dev) >= TBML_BENCHMARK_DEVIATION_PCT) {
    score += 0.35;
    f.push({ code: "invoice_price_deviation", detail: `invoice deviates ${Math.abs(dev)}% from the commodity benchmark`, weight: 0.35 });
  }
  if (payload.goods_value_mismatch) {
    score += 0.25;
    f.push({ code: "goods_value_mismatch", detail: "declared goods inconsistent with shipment capacity/manifest", weight: 0.25 });
  }
  if (payload.payment_goods_route_mismatch) {
    score += 0.30;
    f.push({ code: "third_country_payment", detail: "payment routed through a third country with no role in the trade", weight: 0.30 });
  }
  if (payload.circular_trade) {
    score += 0.30;
    f.push({ code: "circular_trade", detail: "goods return to the origin country through the trade chain", weight: 0.30 });
  }
  if (payload.high_risk_corridor) {
    score += 0.20;
    f.push({ code: "high_risk_corridor", detail: "corridor on the high-risk jurisdiction list", weight: 0.20 });
  }
  const cptyAge = num(payload.counterparty_age_days);
  if (cptyAge !== null && cptyAge < 180) {
    score += 0.15;
    f.push({ code: "young_counterparty", detail: `trade counterparty registered ${cptyAge}d ago`, weight: 0.15 });
  }
  const resale = num(payload.rapid_resale_days);
  if (resale !== null && resale < 30) {
    score += 0.20;
    f.push({ code: "rapid_resale", detail: `goods resold within ${resale}d`, weight: 0.20 });
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no prior trade history for this pair", weight: 0 });
  }
  return result(score, f);
}

/** 16. Insurance claims fraud. */
export function insuranceClaim(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const claims = windowDays(history, 365, now).map((e) => e.payload);
  const me = payload.claimant_id;
  const mine = claims.filter((c) => c.claimant_id === me);
  if (mine.length >= 3) {
    score += 0.25;
    f.push({ code: "repeat_claimant", detail: `${mine.length} claims by this claimant in 12m`, weight: 0.25 });
  }
  const age = num(payload.policy_age_days);
  if (age !== null && age < 30) {
    score += 0.25;
    f.push({ code: "young_policy_claim", detail: `claim filed ${age}d after policy inception`, weight: 0.25 });
  }
  const cov = num(payload.claim_vs_coverage_pct);
  if (cov !== null && cov >= 90) {
    score += 0.15;
    f.push({ code: "max_coverage_claim", detail: `claim is ${cov}% of the coverage limit`, weight: 0.15 });
  }
  const prov = payload.provider_id;
  if (prov) {
    const provClaimants = new Set(claims.filter((c) => c.provider_id === prov && c.claimant_id !== me).map((c) => c.claimant_id));
    if (provClaimants.size >= INSURANCE_PROVIDER_FANOUT) {
      score += 0.30;
      f.push({ code: "provider_collusion_fanout", detail: `provider appears on claims from ${provClaimants.size} other claimants`, weight: 0.30 });
    }
  }
  const loc = payload.location;
  const day = payload.incident_date;
  if (loc && day) {
    const clustered = new Set(claims.filter((c) => c.location === loc && c.incident_date === day && c.claimant_id !== me).map((c) => c.claimant_id));
    if (clustered.size >= 2) {
      score += 0.35;
      f.push({ code: "staged_accident_cluster", detail: `${clustered.size} other claimants report an incident at the same place and date`, weight: 0.35 });
    }
  }
  const delay = num(payload.documentation_delay_days);
  if (delay !== null && delay >= 60) {
    score += 0.10;
    f.push({ code: "late_documentation", detail: `supporting documents arrived ${delay}d after the claim`, weight: 0.10 });
  }
  const upcode = num(payload.upcoding_index);
  if (upcode !== null && upcode >= 0.7) {
    score += 0.25;
    f.push({ code: "upcoding", detail: `procedure-mix anomaly index ${upcode}`, weight: 0.25 });
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no claims history — cluster/collusion signals skipped", weight: 0 });
  }
  return result(score, f);
}

/** 17. Telco fraud — subscription fraud, IRSF/SIM-box, Wangiri. */
export function telco(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  if (payload.kyc_mismatch) {
    score += 0.30;
    f.push({ code: "sim_registration_mismatch", detail: "SIM registration identity does not match the subscriber", weight: 0.30 });
  }
  if (payload.no_payment_history && payload.immediate_premium_usage) {
    score += 0.30;
    f.push({ code: "no_history_premium_usage", detail: "new line with no payment history immediately running premium usage", weight: 0.30 });
  }
  const calls = windowDays(history, 1, now).map((e) => e.payload).filter((p) => p.type === "call");
  const intlPremium = calls.filter((c) => c.destination_tier === "intl_premium");
  if (intlPremium.length >= TELCO_IRSF_CALLS_24H) {
    score += 0.35;
    f.push({ code: "irsf_premium_burst", detail: `${intlPremium.length} international premium-rate calls in 24h`, weight: 0.35 });
  }
  const conc = num(payload.concurrent_calls);
  if (conc !== null && conc >= 8) {
    score += 0.25;
    f.push({ code: "concurrent_call_farm", detail: `${conc} concurrent calls — SIM box`, weight: 0.25 });
  }
  const imeis = new Set(windowDays(history, 7, now).map((e) => e.payload.imei).filter(Boolean));
  if (imeis.size >= 3) {
    score += 0.20;
    f.push({ code: "imei_churn", detail: `line used from ${imeis.size} handsets in 7d`, weight: 0.20 });
  }
  const durations = calls.filter((c) => c.duration_s !== undefined && c.duration_s !== null)
    .map((c) => num(c.duration_s) ?? 0);
  if (durations.length > 0) {
    const shortRatio = durations.filter((d) => d < 5).length / durations.length;
    const cb = num(payload.callback_conversion);
    if (shortRatio >= TELCO_WANGIRI_SHORT_RATIO && cb !== null && cb >= 0.3) {
      score += 0.30;
      f.push({ code: "wangiri_pattern", detail: `${Math.round(shortRatio * 100)}% sub-5s calls with ${cb} callback conversion`, weight: 0.30 });
    }
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no call/usage history — IRSF/Wangiri signals skipped", weight: 0 });
  }
  return result(score, f);
}

/** 18. Tax / VAT fraud — missing-trader & carousel. */
export function taxVat(payload: Payload, history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const age = num(payload.entity_age_days);
  const turnover = num(payload.period_turnover_ngn) ?? 0;
  if (age !== null && age < 180 && turnover >= VAT_CAROUSEL_TURNOVER_NGN) {
    score += 0.35;
    f.push({ code: "new_entity_high_turnover", detail: `entity ${age}d old with ${turnover} period turnover`, weight: 0.35 });
  }
  const zr = num(payload.zero_rated_share);
  if (zr !== null && zr >= 0.8) {
    score += 0.20;
    f.push({ code: "zero_rated_dominance", detail: `${zr} zero-rated sales share`, weight: 0.20 });
  }
  const gap = num(payload.input_output_mismatch_pct);
  if (gap !== null && gap >= 40) {
    score += 0.30;
    f.push({ code: "input_output_gap", detail: `input-VAT claims exceed declared sales by ${gap}%`, weight: 0.30 });
  }
  if (payload.supplier_chain_gap) {
    score += 0.30;
    f.push({ code: "non_filer_in_chain", detail: "a supplier in the chain is itself a non-filer", weight: 0.30 });
  }
  const phoenix = num(payload.directors_shared_with_defunct);
  if (phoenix !== null && phoenix >= 2) {
    score += 0.25;
    f.push({ code: "phoenix_directors", detail: `${phoenix} directors shared with defunct entities`, weight: 0.25 });
  }
  const refunds = num(payload.refund_claim_velocity);
  if (refunds !== null && refunds >= 3) {
    score += 0.15;
    f.push({ code: "refund_velocity", detail: `${refunds} consecutive refund-claim periods`, weight: 0.15 });
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no filing history — chain signals skipped", weight: 0 });
  }
  return result(score, f);
}

/** 19. Romance / pig-butchering payment patterns (behavioural signals only). */
export function romanceScam(payload: Payload, history: HistoryEvent[], _now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const sent = history.map((e) => e.payload)
    .filter((p) => p.direction === "out" && p.counterparty === payload.counterparty)
    .map((p) => num(p.amount_ngn) ?? 0);
  const total = sent.reduce((a, b) => a + b, 0);
  const monotonic = sent.every((b, i) => i === 0 || b >= sent[i - 1]);
  if (sent.length >= ROMANCE_MIN_TRANSFERS && total >= 500_000 && monotonic) {
    score += 0.30;
    f.push({ code: "escalating_remittances", detail: `${sent.length} transfers, monotonically increasing, ${total} total`, weight: 0.30 });
  }
  const relAge = num(payload.relationship_age_days);
  if (relAge !== null && relAge < 90 && total >= 1_000_000) {
    score += 0.25;
    f.push({ code: "young_relationship_large_sum", detail: `${total} sent within ${relAge}d of first contact`, weight: 0.25 });
  }
  if (payload.counterparty_never_met) {
    score += 0.15;
    f.push({ code: "never_met_counterparty", detail: "no shared-geo or co-presence evidence with the counterparty", weight: 0.15 });
  }
  if (payload.crypto_offramp_destination) {
    score += 0.30;
    f.push({ code: "crypto_offramp", detail: "funds terminate at a crypto on/off-ramp", weight: 0.30 });
  }
  if (payload.victim_draws_on_credit) {
    score += 0.20;
    f.push({ code: "credit_funded_remittances", detail: "transfers funded by newly drawn credit", weight: 0.20 });
  }
  const muleScore = num(payload.counterparty_mule_score);
  if (muleScore !== null && muleScore >= REVIEW_MIN) {
    score += 0.25;
    f.push({ code: "counterparty_mule_like", detail: `counterparty mule score ${muleScore}`, weight: 0.25 });
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no transfer history to this counterparty", weight: 0 });
  }
  return result(score, f);
}

/** 20. Ad fraud — click/install fraud, SDK spoofing. */
export function adFraud(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const clicks = windowDays(history, 1, now).map((e) => e.payload);
  const ctits = clicks.filter((c) => c.click_to_install_s !== undefined && c.click_to_install_s !== null)
    .map((c) => num(c.click_to_install_s) ?? 0).sort((a, b) => a - b);
  if (ctits.length >= AD_MIN_CTIT_SAMPLES) {
    const mid = ctits.length >> 1;
    const median = ctits.length % 2 ? ctits[mid] : (ctits[mid - 1] + ctits[mid]) / 2;
    if (median < AD_CTIT_MEDIAN_SECONDS) {
      score += 0.35;
      f.push({ code: "ctit_too_fast", detail: `median click-to-install ${median}s`, weight: 0.35 });
    }
  }
  const dev = payload.device_hash;
  if (dev) {
    const devClicks = clicks.filter((c) => c.device_hash === dev);
    if (devClicks.length >= 20) {
      score += 0.25;
      f.push({ code: "device_click_flood", detail: `${devClicks.length} clicks from one device in 24h`, weight: 0.25 });
    }
  }
  if (payload.device_fingerprint_inconsistent) {
    score += 0.30;
    f.push({ code: "sdk_spoof", detail: "device fingerprint internally inconsistent", weight: 0.30 });
  }
  if (payload.emulator_signature) {
    score += 0.30;
    f.push({ code: "emulator", detail: "emulator instrumentation signature present", weight: 0.30 });
  }
  if (payload.ip_datacenter) {
    score += 0.20;
    f.push({ code: "datacenter_ip", detail: "click originates from a datacenter ASN", weight: 0.20 });
  }
  const rate = num(payload.install_to_action_rate);
  const installs = num(payload.install_count);
  if (rate !== null && installs !== null && installs >= 100 && rate < 0.01) {
    score += 0.25;
    f.push({ code: "empty_conversions", detail: `${installs} installs, action rate ${rate}`, weight: 0.25 });
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no click history — CTIT/velocity signals skipped", weight: 0 });
  }
  return result(score, f);
}

/** 21. Card-present / ATM / cheque-kiting fraud. */
export function cardAtm(payload: Payload, history: HistoryEvent[], now?: Date): Result {
  const f: Factor[] = [];
  let score = 0.05;
  const speed = num(payload.speed_kmh_since_last);
  if (speed !== null && speed >= CARD_IMPOSSIBLE_SPEED_KMH) {
    score += 0.45;
    f.push({ code: "impossible_travel", detail: `implied speed ${speed} km/h since the last card event`, weight: 0.45 });
  }
  const small = windowDays(history, 1, now)
    .map((e) => num(e.payload.amount_ngn) ?? 0)
    .filter((a) => a > 0 && a <= 5_000);
  if (small.length >= 4) {
    score += 0.35;
    f.push({ code: "card_testing", detail: `${small.length} micro-amount authorizations in 24h`, weight: 0.35 });
  }
  const atmReports = num(payload.atm_fraud_reports_7d);
  if (atmReports !== null && atmReports >= 3) {
    score += 0.30;
    f.push({ code: "skimming_cluster_atm", detail: `${atmReports} fraud reports from other cards after using this ATM in 7d`, weight: 0.30 });
  }
  const pinGap = num(payload.pin_change_then_withdrawal_hours);
  if (pinGap !== null && pinGap < 2) {
    score += 0.25;
    f.push({ code: "pin_change_cashout", detail: `withdrawal ${pinGap}h after a PIN change`, weight: 0.25 });
  }
  if (payload.fallback_chip_to_magstripe) {
    score += 0.15;
    f.push({ code: "magstripe_fallback", detail: "chip-capable card fell back to magstripe", weight: 0.15 });
  }
  const kiteGap = num(payload.deposit_withdraw_gap_hours);
  if (kiteGap !== null && kiteGap < 24 && payload.deposit_unverified) {
    score += 0.30;
    f.push({ code: "cheque_kiting", detail: `withdrawal against an unverified deposit within ${kiteGap}h`, weight: 0.30 });
  }
  if (history.length === 0) {
    f.push({ code: "history_unavailable", detail: "no card history — velocity signals skipped", weight: 0 });
  }
  return result(score, f);
}

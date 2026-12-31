"""Generate fixtures/detector_cases.json — the cross-language parity contract.

Every language port (Python, TypeScript, Go, Rust) must reproduce these exact
scores/verdicts from these exact payloads+histories. Regenerate with:
    python3 tests/generate_fixtures.py
"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import detectors  # noqa: E402

NOW = datetime(2026, 10, 30, 12, 0, 0, tzinfo=timezone.utc)


def ev(days_ago, **payload):
    return {"payload": payload,
            "created_at": (NOW - timedelta(days=days_ago)).isoformat()}


CASES = [
    ("app_scam", {"payee_is_new": True, "payee_age_hours": 0.2,
                  "amount_ngn": 500_000, "customer_avg_amount": 10_000,
                  "session_seconds": 20, "device_is_new": True,
                  "payee_mule_score": 0.8}, []),
    ("app_scam", {"amount_ngn": 5_000, "customer_avg_amount": 8_000,
                  "session_seconds": 300}, [ev(1)]),
    ("mule", {}, [ev(1, direction="in", amount_ngn=100_000, counterparty=f"s{i}")
                  for i in range(6)]
                 + [ev(0.5, direction="out", amount_ngn=95_000, counterparty=f"x{i}")
                    for i in range(6)]),
    ("mule", {"dormant_days_before": 120, "shared_device_accounts": 4},
     [ev(1, direction="in", amount_ngn=10_000, counterparty="a")]),
    ("agent", {"baseline_tx_per_day": 1, "float_mismatch_ngn": 250_000,
               "distance_from_registered_km": 12},
     [ev(0.05, type="cash_out", amount_ngn=48_000) for _ in range(4)]),
    ("agent", {"baseline_tx_per_day": 10, "distance_from_registered_km": 1},
     [ev(0.05, type="cash_out", amount_ngn=20_000),
      ev(0.02, type="cash_in", amount_ngn=15_000)]),
    ("loan_stacking", {"thin_file": True},
     [ev(2, lender_id=f"lender{i}") for i in range(3)]),
    ("loan_stacking", {"document_authenticity_score": 72,
                       "first_payment_default": True}, []),
    ("issuance", {"peer_officer_mean_per_day": 5, "peer_officer_std_per_day": 2,
                  "issued_hour_local": 2, "registry_survey_mismatch": True},
     [ev(0.02, certificate=f"C{i}") for i in range(20)]),
    ("issuance", {"peer_officer_mean_per_day": 5, "peer_officer_std_per_day": 2,
                  "issued_hour_local": 11},
     [ev(0.02, certificate="C1") for _ in range(4)]),
    ("channel", {"channel": "ussd", "sim_change_hours": 3,
                 "alert_integrity_fail": True}, []),
    ("channel", {"channel": "ussd", "sim_change_hours": 200,
                 "phone_tenure_days": 400}, []),
    ("ghost_payroll", {"employee_id": "e1", "bank_account_hash": "A",
                       "identity_hash": "X"},
     [ev(1, employee_id="e2", bank_account_hash="A", identity_hash="X"),
      ev(1, employee_id="e3", bank_account_hash="A", identity_hash="Y")]),
    ("ghost_payroll", {"employee_id": "e1", "deceased_registry_hit": True}, []),
    ("subsidy", {"farm_hectares": 2, "claim_ngn": 2_000_000,
                 "farm_geocode_outside_lga": True,
                 "no_field_activity_evidence": True,
                 "claim_id": "c1", "identity_hash": "X"},
     [ev(1, claim_id="c2", identity_hash="X")]),
    ("subsidy", {"farm_hectares": 5, "claim_ngn": 200_000,
                 "claim_id": "c1", "identity_hash": "X"}, []),
    # Round 21 factors (gap closures #1, #2, #6)
    ("channel", {"channel": "ussd", "sim_change_hours": 48,
                 "amount_ngn": 500_000, "phone_tenure_days": 400}, []),
    ("mule", {}, [ev(1, direction="in", amount_ngn=100_000,
                     counterparty=f"s{i}", counterparty_risk=0.6)
                  for i in range(3)]
                 + [ev(1, direction="in", amount_ngn=100_000,
                       counterparty="s3", counterparty_risk=0.1),
                    ev(0.5, direction="out", amount_ngn=80_000,
                       counterparty="x")]),
    ("issuance", {"peer_officer_mean_per_day": 5,
                  "peer_officer_std_per_day": 3, "issued_hour_local": 10,
                  "beneficiary_certificates_30d": 4,
                  "certificate_value_ngn": 12_000_000, "approvals": 1},
     [ev(0.3, certificate="C1"), ev(0.1, certificate="C2")]),
    # Round 22: cumulative step-up + behavioral baseline
    ("channel", {"channel": "ussd", "sim_change_hours": 30,
                 "amount_ngn": 60_000, "phone_tenure_days": 400},
     [ev(0.005, amount_ngn=80_000), ev(0.01, amount_ngn=120_000)]),
    ("behavioral", {"amount_ngn": 900_000},
     [ev(i * 0.1, amount_ngn=10_000 + (i % 3) * 500) for i in range(12)]),
    ("behavioral", {"amount_ngn": 10_500},
     [ev(i * 0.1, amount_ngn=10_000 + (i % 3) * 500) for i in range(12)]),
    ("behavioral", {"amount_ngn": 10_500},
     [ev(0.1, amount_ngn=10_000), ev(0.05, amount_ngn=11_000)]),
    # --- Round 29: gap-closure detectors (2 cases each: attack + legit) ---
    # 10. bec
    ("bec", {"payee_account_changed_recently": True,
             "account_change_to_payment_hours": 20,
             "sender_domain_distance": 1, "urgency_language": True,
             "amount_ngn": 4_500_000, "invoice_avg_amount": 1_500_000,
             "invoice_ref_breaks_series": True},
     [ev(30, invoice_ref="INV-1201"), ev(20, invoice_ref="INV-1202")]),
    ("bec", {"amount_ngn": 1_400_000, "invoice_avg_amount": 1_500_000,
             "invoice_ref": "INV-1203"},
     [ev(30, invoice_ref="INV-1201"), ev(20, invoice_ref="INV-1202")]),
    # 11. bust_out
    ("bust_out", {"utilization_pct": 97, "tenure_months": 18,
                  "utilization_slope_3m": 25, "new_credit_inquiries_90d": 5,
                  "min_payment_only_streak": 4},
     [ev(30 * i, utilization_pct=30 + i * 10, paid_in_full=i < 10)
      for i in range(12, 0, -1)]),
    ("bust_out", {"utilization_pct": 40, "tenure_months": 18},
     [ev(30 * i, utilization_pct=40, paid_in_full=True)
      for i in range(12, 0, -1)]),
    # 12. synthetic_identity
    ("synthetic_identity", {"credit_file_age_days": 200, "id_issue_days": 300,
                            "piggyback_accounts": 3,
                            "credit_velocity_first_year": 7,
                            "no_digital_footprint": True}, []),
    ("synthetic_identity", {"credit_file_age_days": 2500,
                            "id_issue_days": 3000, "phone_tenure_days": 900},
     []),
    # 13. procurement
    ("procurement", {"vendor_bank_matches_employee": True,
                     "contract_value_ngn": 8_000_000, "vendor_age_days": 45},
     []),
    ("procurement", {"contract_value_ngn": 8_000_000, "vendor_age_days": 900,
                     "approval_threshold_ngn": 10_000_000},
     [ev(10, amount_ngn=4_000_000, vendor_id="v1")]),
    # 14. promo_abuse
    ("promo_abuse", {"promo_id": "WELCOME500", "account_id": "a9",
                     "device_hash": "d1", "instrument_hash": "i1",
                     "account_age_hours": 5, "no_organic_activity": True},
     [ev(0.1, promo_id="WELCOME500", account_id="a1", device_hash="d1"),
      ev(0.1, promo_id="WELCOME500", account_id="a2", device_hash="d1"),
      ev(0.1, promo_id="WELCOME500", account_id="a3", instrument_hash="i1"),
      ev(0.1, promo_id="WELCOME500", account_id="a4", instrument_hash="i1")]),
    ("promo_abuse", {"promo_id": "WELCOME500", "account_id": "a9",
                     "device_hash": "d9", "account_age_hours": 720},
     [ev(0.1, promo_id="WELCOME500", account_id="a1", device_hash="d1")]),
    # 15. tbml
    ("tbml", {"invoice_vs_benchmark_pct": 60, "payment_goods_route_mismatch": True,
              "counterparty_age_days": 90, "rapid_resale_days": 14},
     [ev(60, invoice_ref="T-1")]),
    ("tbml", {"invoice_vs_benchmark_pct": 4, "counterparty_age_days": 1500},
     [ev(60, invoice_ref="T-1")]),
    # 16. insurance_claim
    ("insurance_claim", {"claimant_id": "c9", "provider_id": "clinic-7",
                         "location": "ikeja-roundabout",
                         "incident_date": "2026-10-29",
                         "policy_age_days": 12, "claim_vs_coverage_pct": 96},
     [ev(20, claimant_id="c9"), ev(100, claimant_id="c9"),
      ev(200, claimant_id="c9"),
      ev(15, claimant_id="c1", provider_id="clinic-7"),
      ev(15, claimant_id="c2", provider_id="clinic-7"),
      ev(15, claimant_id="c3", provider_id="clinic-7"),
      ev(15, claimant_id="c4", provider_id="clinic-7"),
      ev(15, claimant_id="c5", provider_id="clinic-7")]),
    ("insurance_claim", {"claimant_id": "c9", "provider_id": "clinic-1",
                         "policy_age_days": 400, "claim_vs_coverage_pct": 30},
     [ev(100, claimant_id="c1", provider_id="clinic-2")]),
    # 17. telco
    ("telco", {"concurrent_calls": 12},
     [ev(0.1, type="call", destination_tier="intl_premium", duration_s=300,
         imei=f"imei{i % 4}") for i in range(60)]),
    ("telco", {"concurrent_calls": 1},
     [ev(0.1, type="call", destination_tier="local", duration_s=240,
         imei="imei-fixed") for _ in range(6)]),
    # 18. tax_vat
    ("tax_vat", {"entity_age_days": 90, "period_turnover_ngn": 80_000_000,
                 "input_output_mismatch_pct": 55,
                 "directors_shared_with_defunct": 3,
                 "refund_claim_velocity": 4},
     [ev(30, filing="vat", period="2026-09")]),
    ("tax_vat", {"entity_age_days": 2000, "period_turnover_ngn": 12_000_000,
                 "input_output_mismatch_pct": 5},
     [ev(30, filing="vat", period="2026-09")]),
    # 19. romance_scam
    ("romance_scam", {"counterparty": "lover-x", "relationship_age_days": 60,
                      "crypto_offramp_destination": True,
                      "counterparty_never_met": True},
     [ev(0.8, direction="out", amount_ngn=100_000, counterparty="lover-x"),
      ev(0.6, direction="out", amount_ngn=200_000, counterparty="lover-x"),
      ev(0.4, direction="out", amount_ngn=350_000, counterparty="lover-x"),
      ev(0.2, direction="out", amount_ngn=500_000, counterparty="lover-x")]),
    ("romance_scam", {"counterparty": "employer-ng"},
     [ev(0.9, direction="out", amount_ngn=45_000, counterparty="employer-ng"),
      ev(0.5, direction="out", amount_ngn=30_000, counterparty="employer-ng")]),
    # 20. ad_fraud
    ("ad_fraud", {"device_hash": "dev-bot-1", "emulator_signature": True,
                  "ip_datacenter": True},
     [ev(0.05, device_hash=f"dev-bot-{i % 3}", click_to_install_s=1.5)
      for i in range(14)]),
    ("ad_fraud", {"device_hash": "dev-human-1"},
     [ev(0.1, device_hash=f"dev-h-{i}", click_to_install_s=95.0)
      for i in range(12)]),
    # 21. card_atm
    ("card_atm", {"speed_kmh_since_last": 2400,
                  "pin_change_then_withdrawal_hours": 0.5},
     [ev(0.05, amount_ngn=200_000, atm_id="atm-lekki-4")]),
    ("card_atm", {"speed_kmh_since_last": 30},
     [ev(0.05, amount_ngn=40_000, atm_id="atm-lekki-4")]),
]


def main():
    out = {"generated_at": NOW.isoformat(), "note":
           "Scores computed by the Python reference implementation; every "
           "language port must match score (3dp) and verdict.", "cases": []}
    for name, payload, history in CASES:
        score, verdict, factors = detectors.DETECTORS[name](
            payload, history, now=NOW)
        out["cases"].append({
            "detector": name, "payload": payload, "history": history,
            "expected": {"score": score, "verdict": verdict,
                         "factor_codes": [f["code"] for f in factors]}})
    dest = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "fixtures", "detector_cases.json")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "w") as fh:
        json.dump(out, fh, indent=2)
    print(f"wrote {len(out['cases'])} cases -> {dest}")


if __name__ == "__main__":
    main()

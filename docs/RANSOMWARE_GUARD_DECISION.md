# ransomware_guard — Architecture Decision (W18)

Round 33. The audit flagged `services/python/ransomware_guard` as liminal:
a complete, tested library (13 passing tests) that no running service
imports.

## Decision: KEEP AS LIBRARY — do not promote to a service, do not delete

**Why not delete:** the detection logic is real and correct — sliding-window
delete/overwrite rate detection, Shannon-entropy spike analysis, mass
extension-change detection, dual-control lockdown clearance, tamper-evident
audit integration. This is exactly the behavior you want written once and
reused, and it is already tested.

**Why not promote to a standalone service:** the detector needs to sit IN
the storage write path to be useful — a separate service watching an event
stream would add a network hop between "ransomware pattern detected" and
"storage locked down", which is precisely the wrong place for latency. The
correct integration is embedding the library in the storage gateway's write
path, not wrapping it in HTTP.

## Integration contract (for the storage gateway wave)

1. The storage gateway calls `RansomwareGuard.record_delete() /
   record_overwrite() / record_upload()` synchronously in the write path.
2. On lockdown, the gateway's `_assert_writable` reads the shared
   `STORAGE_READ_ONLY` state and rejects writes (the detector docstring
   already names this contract).
3. Lockdown clearance keeps dual control — two distinct principals, both
   recorded in the clearance ledger.
4. The Rust gateway mirrors the contract (it already consumes the same
   lockdown state file).

## Status

- Library: production-grade, tested (13/13 green as of this round).
- Wiring: **pending** the storage gateway integration wave — recorded here
  so the audit trail shows this was a deliberate deferral, not an orphan.

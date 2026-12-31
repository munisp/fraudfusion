package main

// Round 36 Phase 6 — flow-of-funds atomicity proof.
//
// These tests run against a real PostgreSQL (embedded in CI) and prove the
// two properties that protect confidence in the platform:
//
//  1. REPLAY SAFETY: posting the same journal twice (client retry after a
//     timeout) yields exactly ONE journal, TWO postings and ONE outbox row —
//     money can never move twice because a network hiccup retried.
//  2. ALL-OR-NOTHING: a journal whose postings reject (unknown account) leaves
//     NO journal, NO postings and NO outbox rows — a half-written money
//     movement is impossible.

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func atomicityPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	databaseURL := os.Getenv("LEDGER_INTEGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("LEDGER_INTEGRATION_DATABASE_URL not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestPostJournalReplayLeavesSingleRows(t *testing.T) {
	pool := atomicityPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tenant := "atomicity-replay-test"
	// Fixed UUIDs must not collide with other integration tests sharing the
	// database: the ledger_accounts primary key is the bare id, so the
	// (tenant, code, currency) conflict target does not absorb a collision.
	debit := "77777777-7777-4777-8777-777777777777"
	credit := "88888888-8888-4888-8888-888888888888"
	if _, err := pool.Exec(ctx, `INSERT INTO ledger_accounts (id,tenant_id,account_code,account_type,currency) VALUES ($1::uuid,$2,'replay-debit','asset','NGN'),($3::uuid,$2,'replay-credit','liability','NGN') ON CONFLICT (tenant_id,account_code,currency) DO NOTHING`, debit, tenant, credit); err != nil {
		t.Fatal(err)
	}

	application := &service{db: pool}
	testID, err := randomUUID()
	if err != nil {
		t.Fatal(err)
	}
	request := journalRequest{
		IdempotencyKey: "atomicity-replay-" + testID,
		JournalType:    "settlement",
		DebitAccountID: debit, CreditAccountID: credit,
		Amount: "1000.000000", Currency: "NGN", ExternalRef: "atomicity-test",
		Settlement: &settlementInstruction{Provider: "simulator", ProviderReference: "atomicity-" + testID, Direction: "outbound"},
	}
	principal := principal{TenantID: tenant, ActorID: "atomicity-test", Roles: map[string]struct{}{"ledger:write": {}}}

	first, err := application.postJournal(ctx, principal, request)
	if err != nil {
		t.Fatal(err)
	}
	// Replay the identical request three times (aggressive retry storm).
	for i := 0; i < 3; i++ {
		replay, err := application.postJournal(ctx, principal, request)
		if err != nil {
			t.Fatalf("replay %d errored: %v", i, err)
		}
		if replay.Created || replay.JournalID != first.JournalID {
			t.Fatalf("replay %d created a duplicate journal", i)
		}
	}

	var journals, postings, outbox int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_journals WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, request.IdempotencyKey).Scan(&journals); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_postings WHERE tenant_id=$1 AND journal_id=$2::uuid`, tenant, first.JournalID).Scan(&postings); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_outbox WHERE tenant_id=$1 AND journal_id=$2::uuid`, tenant, first.JournalID).Scan(&outbox); err != nil {
		t.Fatal(err)
	}
	if journals != 1 || postings != 2 || outbox != 1 {
		t.Fatalf("replay duplicated state: journals=%d (want 1), postings=%d (want 2), outbox=%d (want 1)", journals, postings, outbox)
	}
}

func TestPostJournalRejectionLeavesNoPartialState(t *testing.T) {
	pool := atomicityPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tenant := "atomicity-reject-test"
	// Only the debit account exists; the credit account FK must reject.
	debit := "99999999-9999-4999-8999-999999999999"
	ghostCredit := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if _, err := pool.Exec(ctx, `INSERT INTO ledger_accounts (id,tenant_id,account_code,account_type,currency) VALUES ($1::uuid,$2,'reject-debit','asset','NGN') ON CONFLICT (tenant_id,account_code,currency) DO NOTHING`, debit, tenant); err != nil {
		t.Fatal(err)
	}

	application := &service{db: pool}
	testID, err := randomUUID()
	if err != nil {
		t.Fatal(err)
	}
	request := journalRequest{
		IdempotencyKey: "atomicity-reject-" + testID,
		JournalType:    "settlement",
		DebitAccountID: debit, CreditAccountID: ghostCredit,
		Amount: "250.000000", Currency: "NGN", ExternalRef: "atomicity-reject",
		Settlement: &settlementInstruction{Provider: "simulator", ProviderReference: "reject-" + testID, Direction: "outbound"},
	}
	principal := principal{TenantID: tenant, ActorID: "atomicity-test", Roles: map[string]struct{}{"ledger:write": {}}}

	if _, err := application.postJournal(ctx, principal, request); err == nil {
		t.Fatal("journal against a nonexistent credit account must reject")
	}

	var journals, postings, outbox int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_journals WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, request.IdempotencyKey).Scan(&journals); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_postings WHERE tenant_id=$1`, tenant).Scan(&postings); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_outbox WHERE tenant_id=$1`, tenant).Scan(&outbox); err != nil {
		t.Fatal(err)
	}
	if journals != 0 || postings != 0 || outbox != 0 {
		t.Fatalf("rejected journal left partial state: journals=%d, postings=%d, outbox=%d (all must be 0)", journals, postings, outbox)
	}
}

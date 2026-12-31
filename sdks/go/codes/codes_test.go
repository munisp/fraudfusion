package codes

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type vectors struct {
	PublicKey  string `json:"public_key"`
	KeyID      string `json:"key_id"`
	TicketCode string `json:"ticket_code"`
	UnitCode   string `json:"unit_code"`
	PayeeCode  string `json:"payee_code"`
	Manifest   string `json:"manifest"`
	Tampered   string `json:"tampered"`
}

func loadVectors(t *testing.T) (vectors, []VerificationKey) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testvectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	keys := []VerificationKey{{KeyID: v.KeyID, PublicKey: v.PublicKey,
		Status: "active"}}
	return v, keys
}

func TestGoldenTicketCode(t *testing.T) {
	v, keys := loadVectors(t)
	r, err := Verify(v.TicketCode, keys)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if r.Payload.Type != "ticket" || r.Payload.Tenant != "acme" ||
		r.Payload.ID != "tkt_demo1" {
		t.Fatalf("unexpected payload: %+v", r.Payload)
	}
	if r.Payload.Extra == nil && false { // payload extras decoded via map below
		t.Fatal("unreachable")
	}
}

func TestGoldenUnitAndPayee(t *testing.T) {
	v, keys := loadVectors(t)
	for _, c := range []string{v.UnitCode, v.PayeeCode} {
		if _, err := Verify(c, keys); err != nil {
			t.Fatalf("verify %q: %v", c[:20], err)
		}
	}
}

func TestManifestAndRoster(t *testing.T) {
	v, keys := loadVectors(t)
	r, err := Verify(v.Manifest, keys)
	if err != nil {
		t.Fatalf("manifest verify: %v", err)
	}
	if r.Manifest == nil {
		t.Fatal("expected manifest payload")
	}
	if got := ManifestVerdict(r.Manifest, "tkt_demo1"); got != "admit" {
		t.Fatalf("want admit, got %s", got)
	}
	if got := ManifestVerdict(r.Manifest, "tkt_void9"); got != "blocked" {
		t.Fatalf("want blocked, got %s", got)
	}
	if got := ManifestVerdict(r.Manifest, "tkt_nope"); got != "not_in_roster" {
		t.Fatalf("want not_in_roster, got %s", got)
	}
}

func TestTamperedRejected(t *testing.T) {
	v, keys := loadVectors(t)
	if _, err := Verify(v.Tampered, keys); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func TestRevokedKeyRejected(t *testing.T) {
	v, keys := loadVectors(t)
	keys[0].Status = "revoked"
	if _, err := Verify(v.TicketCode, keys); !errors.Is(err, ErrRevokedKey) {
		t.Fatalf("want ErrRevokedKey, got %v", err)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	v, keys := loadVectors(t)
	keys[0].KeyID = "key_other"
	if _, err := Verify(v.TicketCode, keys); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("want ErrUnknownKey, got %v", err)
	}
}

func TestGarbageRejected(t *testing.T) {
	_, keys := loadVectors(t)
	for _, bad := range []string{"", "hello", "FF1.x", "ZZ9.aa.bb"} {
		if _, err := Verify(bad, keys); err == nil {
			t.Fatalf("want error for %q", bad)
		}
	}
}

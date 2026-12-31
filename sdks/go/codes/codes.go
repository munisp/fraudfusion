// Package codes provides native FF1 / FF2 / FFM verification for Go
// services (Round 61) — gateways and backend workers verify FraudFusion
// signed codes offline, without calling the platform.
//
//	FF1.<b64url payload>.<b64url sig>   — tickets, units, payees, delegates
//	FF2.<b64url payload>.<b64url sig>   — rolling live codes (120s window)
//	FFM.<b64url manifest>.<b64url sig>  — signed gate manifests
//
// Standard library only (crypto/ed25519). Trust rules mirror the Python
// service: unknown key id, revoked keys, signature mismatch and stale FF2
// windows all fail closed.
package codes

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// VerificationKey is one tenant public key as served by GET /v1/keys/public.
type VerificationKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // base64url raw Ed25519 key
	Status    string `json:"status"`     // active | retired | revoked
}

// Payload is the decoded FF1/FF2 payload (manifests use ManifestPayload).
type Payload struct {
	V      int            `json:"v"`
	Type   string         `json:"t"`
	Tenant string         `json:"tn"`
	ID     string         `json:"id"`
	Nonce  string         `json:"n"`
	KeyID  string         `json:"k"`
	Window *int64         `json:"w"`
	Extra  map[string]any `json:"-"`
}

// ManifestPayload is the decoded FFM body.
type ManifestPayload struct {
	EventID  string   `json:"event_id"`
	IssuedAt int64    `json:"issued_at"`
	Valid    []string `json:"valid"`
	Blocked  []string `json:"blocked"`
}

// Result of a successful verification.
type Result struct {
	Version  string
	Payload  Payload
	Manifest *ManifestPayload // non-nil only for FFM
}

var (
	ErrMalformed = errors.New("malformed code — not FF1/FF2/FFM")
	ErrUnknownKey = errors.New("unknown signing key")
	ErrRevokedKey = errors.New("signing key revoked")
	ErrBadSignature = errors.New("signature does not verify — forged or tampered")
	ErrStaleLiveCode = errors.New("stale live code (screenshot?)")
)

func b64d(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// Verify checks an FF1/FF2/FFM signed object against the tenant's key set.
func Verify(code string, keys []VerificationKey) (*Result, error) {
	parts := strings.Split(code, ".")
	if len(parts) != 3 ||
		(parts[0] != "FF1" && parts[0] != "FF2" && parts[0] != "FFM") {
		return nil, ErrMalformed
	}
	version, body, sigText := parts[0], parts[1], parts[2]
	raw, err := b64d(body)
	if err != nil {
		return nil, ErrMalformed
	}
	sig, err := b64d(sigText)
	if err != nil {
		return nil, ErrMalformed
	}

	if version == "FFM" {
		// Manifests carry no key id: try every non-revoked key.
		for _, k := range keys {
			if k.Status == "revoked" {
				continue
			}
			pub, err := b64d(k.PublicKey)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				continue
			}
			if ed25519.Verify(ed25519.PublicKey(pub), []byte(body), sig) {
				var m ManifestPayload
				if err := json.Unmarshal(raw, &m); err != nil {
					return nil, ErrMalformed
				}
				return &Result{Version: version, Manifest: &m}, nil
			}
		}
		return nil, ErrBadSignature
	}

	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, ErrMalformed
	}
	var key *VerificationKey
	for i := range keys {
		if keys[i].KeyID == p.KeyID {
			key = &keys[i]
			break
		}
	}
	if key == nil {
		return nil, ErrUnknownKey
	}
	if key.Status == "revoked" {
		return nil, ErrRevokedKey
	}
	pub, err := b64d(key.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, ErrMalformed
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(body), sig) {
		return nil, ErrBadSignature
	}
	if version == "FF2" {
		w := time.Now().Unix() / 120
		if p.Window == nil || abs64(w-*p.Window) > 1 {
			return nil, ErrStaleLiveCode
		}
	}
	return &Result{Version: version, Payload: p}, nil
}

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// ManifestVerdict applies a verified manifest roster to an entity id.
func ManifestVerdict(m *ManifestPayload, entityID string) string {
	for _, b := range m.Blocked {
		if b == entityID {
			return "blocked"
		}
	}
	if m.Valid != nil {
		found := false
		for _, v := range m.Valid {
			if v == entityID {
				found = true
				break
			}
		}
		if !found {
			return "not_in_roster"
		}
	}
	return "admit"
}

func (r *Result) String() string {
	if r.Manifest != nil {
		return fmt.Sprintf("FFM(event=%s valid=%d blocked=%d)",
			r.Manifest.EventID, len(r.Manifest.Valid), len(r.Manifest.Blocked))
	}
	return fmt.Sprintf("%s(type=%s tenant=%s id=%s)",
		r.Version, r.Payload.Type, r.Payload.Tenant, r.Payload.ID)
}

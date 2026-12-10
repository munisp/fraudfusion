package apisix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gw.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const validYAML = `
version: "1"
routes:
  - id: kyc-verify
    uri: /api/v1/kyc/verify/*
    methods: [POST]
    upstream_url: http://kyc-api:8086
    public: true
    plugins:
      key-auth: {}
      limit-req: {rate: 10, burst: 5, key: consumer_name}
  - id: internal-health
    uri: /internal/health
    methods: [GET]
    upstream_url: http://svc:8080
    public: false
consumers:
  - username: partner-a
    plugins:
      key-auth: {key: "ref"}
`

func TestLoadConfigValid(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, validYAML))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Routes) != 2 || len(cfg.Consumers) != 1 {
		t.Errorf("unexpected counts: %d routes, %d consumers",
			len(cfg.Routes), len(cfg.Consumers))
	}
}

func TestPublicRouteRequiresAuth(t *testing.T) {
	body := `
routes:
  - id: open
    uri: /api/v1/x
    methods: [POST]
    upstream_url: http://svc:8080
    public: true
    plugins:
      limit-req: {rate: 1}
`
	_, err := LoadConfig(writeConfig(t, body))
	if err == nil || !strings.Contains(err.Error(), "no auth plugin") {
		t.Errorf("expected auth-plugin failure, got %v", err)
	}
}

func TestPublicRouteRequiresRateLimit(t *testing.T) {
	body := `
routes:
  - id: open
    uri: /api/v1/x
    methods: [POST]
    upstream_url: http://svc:8080
    public: true
    plugins:
      key-auth: {}
`
	_, err := LoadConfig(writeConfig(t, body))
	if err == nil || !strings.Contains(err.Error(), "no rate-limit") {
		t.Errorf("expected rate-limit failure, got %v", err)
	}
}

func TestPrivateRouteNeedsNoPlugins(t *testing.T) {
	body := `
routes:
  - id: internal
    uri: /internal/x
    methods: [GET]
    upstream_url: http://svc:8080
    public: false
`
	if _, err := LoadConfig(writeConfig(t, body)); err != nil {
		t.Errorf("internal route should validate clean: %v", err)
	}
}

func TestDuplicateRouteIDRejected(t *testing.T) {
	body := `
routes:
  - id: a
    uri: /x
    methods: [GET]
    upstream_url: http://svc:1
  - id: a
    uri: /y
    methods: [GET]
    upstream_url: http://svc:1
`
	_, err := LoadConfig(writeConfig(t, body))
	if err == nil || !strings.Contains(err.Error(), "duplicate route id") {
		t.Errorf("expected duplicate-id failure, got %v", err)
	}
}

func TestInvalidUpstreamRejected(t *testing.T) {
	body := `
routes:
  - id: a
    uri: /x
    methods: [GET]
    upstream_url: not-a-url
`
	_, err := LoadConfig(writeConfig(t, body))
	if err == nil || !strings.Contains(err.Error(), "invalid upstream_url") {
		t.Errorf("expected upstream failure, got %v", err)
	}
}

func TestConsumerWithoutCredentialRejected(t *testing.T) {
	body := `
routes:
  - id: a
    uri: /x
    methods: [GET]
    upstream_url: http://svc:1
consumers:
  - username: naked
`
	_, err := LoadConfig(writeConfig(t, body))
	if err == nil || !strings.Contains(err.Error(), "no credential plugin") {
		t.Errorf("expected consumer failure, got %v", err)
	}
}

func TestAuthExemptionRequiresIPRestriction(t *testing.T) {
	body := `
routes:
  - id: vendor-callback
    uri: /api/v1/vendor/callback
    methods: [POST]
    upstream_url: http://svc:8080
    public: true
    auth_exemption_reason: "vendor cannot present credentials"
    plugins:
      limit-req: {rate: 10}
`
	_, err := LoadConfig(writeConfig(t, body))
	if err == nil || !strings.Contains(err.Error(), "no ip-restriction") {
		t.Errorf("exemption without ip-restriction must fail, got %v", err)
	}
}

func TestAuthExemptionValid(t *testing.T) {
	body := `
routes:
  - id: vendor-callback
    uri: /api/v1/vendor/callback
    methods: [POST]
    upstream_url: http://svc:8080
    public: true
    auth_exemption_reason: "vendor callback; in-service shared secret"
    plugins:
      limit-req: {rate: 10}
      ip-restriction: {whitelist: ["10.0.0.0/8"]}
`
	if _, err := LoadConfig(writeConfig(t, body)); err != nil {
		t.Errorf("documented exemption with ip-restriction should pass: %v", err)
	}
}

func TestMissingRouteIDsReportsDrift(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, validYAML))
	if err != nil {
		t.Fatal(err)
	}
	missing := cfg.MissingRouteIDs([]string{"kyc-verify"})
	if len(missing) != 1 || missing[0] != "internal-health" {
		t.Errorf("unexpected drift report %v", missing)
	}
	if m := cfg.MissingRouteIDs([]string{"kyc-verify", "internal-health"}); len(m) != 0 {
		t.Errorf("expected no drift, got %v", m)
	}
}

func TestShippedConfigIsValid(t *testing.T) {
	// The real deploy/gateway/apisix-routes.yaml must always pass its own
	// validator — this is the CI gate for the GitOps workflow.
	path := filepath.Join("..", "..", "..", "deploy", "gateway", "apisix-routes.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("repo-root config not present in this checkout: %v", err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("shipped gateway config failed validation: %v", err)
	}
	public := 0
	for _, r := range cfg.Routes {
		if r.Public {
			public++
		}
	}
	if public == 0 {
		t.Error("shipped config declares no public routes")
	}
}

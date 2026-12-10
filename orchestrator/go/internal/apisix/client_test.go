package apisix

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newFakeAdmin(t *testing.T, handler http.HandlerFunc) (*Client, func()) {
	t.Helper()
	srv := httptest.NewServer(handler)
	client, err := NewClient(srv.URL, "test-admin-key")
	if err != nil {
		srv.Close()
		t.Fatalf("NewClient: %v", err)
	}
	return client, srv.Close
}

func TestCreateRouteWithPlugins(t *testing.T) {
	var captured map[string]interface{}
	client, closeFn := newFakeAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apisix/admin/routes/kyc-verify" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("X-API-KEY") != "test-admin-key" {
			t.Errorf("missing/incorrect admin key header")
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &captured); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
	})
	defer closeFn()

	route := Route{
		ID: "kyc-verify", URI: "/api/v1/kyc/verify/*", Methods: []string{"POST"},
		UpstreamURL: "http://kyc-api:8086",
		Plugins: map[string]interface{}{
			"key-auth":  map[string]interface{}{},
			"limit-req": map[string]interface{}{"rate": 10, "burst": 5},
		},
	}
	if err := client.CreateRoute(context.Background(), route); err != nil {
		t.Fatalf("CreateRoute: %v", err)
	}
	plugins, ok := captured["plugins"].(map[string]interface{})
	if !ok {
		t.Fatalf("plugins missing from payload: %v", captured)
	}
	if _, ok := plugins["key-auth"]; !ok {
		t.Errorf("key-auth plugin not transmitted")
	}
	if _, ok := plugins["limit-req"]; !ok {
		t.Errorf("limit-req plugin not transmitted")
	}
}

func TestCreateRouteWithoutPluginsOmitsKey(t *testing.T) {
	var captured map[string]interface{}
	client, closeFn := newFakeAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusOK)
	})
	defer closeFn()
	err := client.CreateRoute(context.Background(), Route{
		ID: "plain", URI: "/health", Methods: []string{"GET"},
		UpstreamURL: "http://svc:8080",
	})
	if err != nil {
		t.Fatalf("CreateRoute: %v", err)
	}
	if _, present := captured["plugins"]; present {
		t.Errorf("plugins key must be omitted when nil, got %v", captured)
	}
}

func TestCreateConsumer(t *testing.T) {
	var capturedPath string
	var captured map[string]interface{}
	client, closeFn := newFakeAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &captured)
		w.WriteHeader(http.StatusCreated)
	})
	defer closeFn()

	consumer := Consumer{
		Username: "partner-acme",
		Plugins: map[string]interface{}{
			"key-auth":    map[string]interface{}{"key": "secret-ref"},
			"limit-count": map[string]interface{}{"count": 5000, "time_window": 3600},
		},
	}
	if err := client.CreateConsumer(context.Background(), consumer); err != nil {
		t.Fatalf("CreateConsumer: %v", err)
	}
	if capturedPath != "/apisix/admin/consumers/partner-acme" {
		t.Errorf("unexpected consumer path %s", capturedPath)
	}
	if captured["username"] != "partner-acme" {
		t.Errorf("username not transmitted: %v", captured)
	}
}

func TestCreateConsumerValidation(t *testing.T) {
	client, closeFn := newFakeAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("no request should reach the server on invalid input")
	})
	defer closeFn()
	if err := client.CreateConsumer(context.Background(), Consumer{}); err == nil {
		t.Error("empty username must fail")
	}
	if err := client.CreateConsumer(context.Background(),
		Consumer{Username: "x"}); err == nil {
		t.Error("consumer without credential plugin must fail")
	}
}

func TestListRouteIDs(t *testing.T) {
	client, closeFn := newFakeAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/apisix/admin/routes") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"list":[{"value":{"id":"kyc-verify"}},{"value":{"id":"aml-screen"}}],"total":2}`))
	})
	defer closeFn()
	ids, err := client.ListRouteIDs(context.Background())
	if err != nil {
		t.Fatalf("ListRouteIDs: %v", err)
	}
	if len(ids) != 2 || ids[0] != "kyc-verify" || ids[1] != "aml-screen" {
		t.Errorf("unexpected ids %v", ids)
	}
}

func TestCreateRouteServerErrorSurfaces(t *testing.T) {
	client, closeFn := newFakeAdmin(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error_msg":"bad plugin config"}`))
	})
	defer closeFn()
	err := client.CreateRoute(context.Background(), Route{
		ID: "bad", URI: "/x", Methods: []string{"GET"},
		UpstreamURL: "http://svc:1",
	})
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Errorf("expected status-bearing error, got %v", err)
	}
}

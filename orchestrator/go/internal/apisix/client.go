package apisix

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/munisp/fraudfusion/orchestrator/go/internal/backoff"
	"github.com/munisp/fraudfusion/orchestrator/go/internal/httpx"
)

// Client manages routes through the APISIX Admin API.
type Client struct {
	adminURL   string
	apiKey     string
	httpClient *http.Client
}

// Route is the minimum route definition needed for a gateway route upsert.
type Route struct {
	ID          string
	URI         string
	Methods     []string
	UpstreamURL string
	// Plugins carries the APISIX plugin config for the route (key-auth,
	// limit-req, request-validation, ...). Nil means no plugins.
	Plugins map[string]interface{}
}

// Consumer is an API consumer (partner/TPP) with credential plugins —
// the Cashfree pattern: per-consumer key-auth, IP restriction and rate
// limits synced from the platform's own API-key store.
type Consumer struct {
	Username string
	Plugins  map[string]interface{}
}

// routeView is the live route shape returned by the Admin API.
type routeView struct {
	ID string `json:"id"`
}

func NewClient(adminURL, apiKey string) (*Client, error) {
	adminURL = strings.TrimRight(adminURL, "/")
	if adminURL == "" || apiKey == "" {
		return nil, fmt.Errorf("APISIX admin URL and API key are required")
	}
	if _, err := url.ParseRequestURI(adminURL); err != nil {
		return nil, fmt.Errorf("invalid APISIX admin URL: %w", err)
	}
	return &Client{adminURL: adminURL, apiKey: apiKey, httpClient: &http.Client{Timeout: 10 * time.Second, Transport: httpx.SharedTransport()}}, nil
}

// CreateRoute creates or replaces a named APISIX route via PUT /apisix/admin/routes/{id}.
func (c *Client) CreateRoute(ctx context.Context, route Route) error {
	if route.ID == "" || !strings.HasPrefix(route.URI, "/") || route.UpstreamURL == "" {
		return fmt.Errorf("route ID, absolute URI path, and upstream URL are required")
	}
	upstream, err := url.Parse(route.UpstreamURL)
	if err != nil || upstream.Scheme == "" || upstream.Host == "" {
		return fmt.Errorf("invalid APISIX upstream URL")
	}
	if len(route.Methods) == 0 {
		return fmt.Errorf("at least one route method is required")
	}

	payload := map[string]interface{}{
		"uri":     route.URI,
		"methods": route.Methods,
		"upstream": map[string]interface{}{
			"type":  "roundrobin",
			"nodes": map[string]int{upstream.Host: 1},
		},
	}
	if len(route.Plugins) > 0 {
		payload["plugins"] = route.Plugins
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode APISIX route: %w", err)
	}

	endpoint := fmt.Sprintf("%s/apisix/admin/routes/%s", c.adminURL, url.PathEscape(route.ID))
	return backoff.Do(ctx, backoff.Default(), func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("create APISIX route request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-KEY", c.apiKey)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("call APISIX Admin API: %w", err)
		}
		defer resp.Body.Close()
		responseBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return fmt.Errorf("read APISIX route response: %w", err)
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			return fmt.Errorf("APISIX route upsert returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(responseBody)))
		}
		return nil
	})
}

// CreateConsumer creates or replaces an APISIX consumer via
// PUT /apisix/admin/consumers/{username}. The username is the credential
// identity; plugins hold key-auth / limit-count / ip-restriction config.
func (c *Client) CreateConsumer(ctx context.Context, consumer Consumer) error {
	if consumer.Username == "" {
		return fmt.Errorf("consumer username is required")
	}
	if len(consumer.Plugins) == 0 {
		return fmt.Errorf("consumer must carry at least one credential plugin")
	}
	payload := map[string]interface{}{
		"username": consumer.Username,
		"plugins":  consumer.Plugins,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode APISIX consumer: %w", err)
	}
	endpoint := fmt.Sprintf("%s/apisix/admin/consumers/%s", c.adminURL,
		url.PathEscape(consumer.Username))
	return backoff.Do(ctx, backoff.Default(), func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint,
			bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("create APISIX consumer request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-KEY", c.apiKey)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("call APISIX Admin API: %w", err)
		}
		defer resp.Body.Close()
		responseBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return fmt.Errorf("read APISIX consumer response: %w", err)
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			return fmt.Errorf("APISIX consumer upsert returned status %d: %s",
				resp.StatusCode, strings.TrimSpace(string(responseBody)))
		}
		return nil
	})
}

// ListRouteIDs returns the IDs of all routes currently live on the gateway —
// used by the declarative sync to compute drift.
func (c *Client) ListRouteIDs(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.adminURL+"/apisix/admin/routes?page_size=1000", nil)
	if err != nil {
		return nil, fmt.Errorf("create APISIX list request: %w", err)
	}
	req.Header.Set("X-API-KEY", c.apiKey)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call APISIX Admin API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("APISIX route list returned status %d", resp.StatusCode)
	}
	var page struct {
		List []struct {
			Value routeView `json:"value"`
		} `json:"list"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&page); err != nil {
		return nil, fmt.Errorf("decode APISIX route list: %w", err)
	}
	ids := make([]string, 0, len(page.List))
	for _, item := range page.List {
		ids = append(ids, item.Value.ID)
	}
	return ids, nil
}

// Health performs a real authenticated read against the Admin API so /health
// reflects actual APISIX availability.
func (c *Client) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.adminURL+"/apisix/admin/routes?page_size=1", nil)
	if err != nil {
		return fmt.Errorf("create APISIX health request: %w", err)
	}
	req.Header.Set("X-API-KEY", c.apiKey)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("call APISIX Admin API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("APISIX Admin API unhealthy: status %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) Close() error { return nil }

package apisix

// Declarative gateway configuration (Round 35).
//
// The Cashfree/GitOps pattern applied to FraudFusion: one YAML file in the
// repo (deploy/gateway/apisix-routes.yaml) is the single source of truth for
// gateway routes, their security plugins, and API consumers. Pull requests
// run validation + drift diff; merge runs the sync. Operators never click
// routes into a dashboard.
//
// Validation enforces the platform's gateway security contract:
//   - every route has an id, an absolute URI, at least one method, a valid
//     upstream URL
//   - every route exposed to partner traffic (public: true) MUST carry an
//     auth plugin (key-auth or openid-connect) AND a rate limit (limit-req
//     or limit-count) — an unauthenticated or unlimited public route fails
//     the build, not the audit
//   - ids and consumer usernames are unique

import (
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// RouteSpec is one declarative route.
type RouteSpec struct {
	ID          string                 `yaml:"id"`
	URI         string                 `yaml:"uri"`
	Methods     []string               `yaml:"methods"`
	UpstreamURL string                 `yaml:"upstream_url"`
	Public      bool                   `yaml:"public"` // partner/TPP-facing
	Description string                 `yaml:"description"`
	Plugins     map[string]interface{} `yaml:"plugins"`
	// AuthExemptionReason documents why a public route legitimately carries
	// no edge auth plugin — e.g. a gateway-vendor callback (Africa's Talking
	// USSD) that cannot present an API key and is instead pinned by
	// ip-restriction plus an in-service shared-secret header. The exemption
	// is mandatory text in the config (auditable), never silent.
	AuthExemptionReason string `yaml:"auth_exemption_reason"`
}

// ConsumerSpec is one declarative API consumer.
type ConsumerSpec struct {
	Username    string                 `yaml:"username"`
	Description string                 `yaml:"description"`
	Plugins     map[string]interface{} `yaml:"plugins"`
}

// Config is the root of the declarative gateway file.
type Config struct {
	Version   string         `yaml:"version"`
	Routes    []RouteSpec    `yaml:"routes"`
	Consumers []ConsumerSpec `yaml:"consumers"`
}

// authPlugins are the plugin names that authenticate a request at the edge.
var authPlugins = []string{"key-auth", "openid-connect", "jwt-auth", "hmac-auth"}

// limitPlugins are the plugin names that bound request volume.
var limitPlugins = []string{"limit-req", "limit-count", "limit-conn"}

func hasAnyPlugin(plugins map[string]interface{}, names []string) string {
	for _, n := range names {
		if _, ok := plugins[n]; ok {
			return n
		}
	}
	return ""
}

// LoadConfig parses and validates a declarative gateway config file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read gateway config: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse gateway config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate enforces the security contract; the first problem wins.
func (c *Config) Validate() error {
	if len(c.Routes) == 0 {
		return fmt.Errorf("gateway config declares no routes")
	}
	seenRoutes := map[string]bool{}
	for _, r := range c.Routes {
		if r.ID == "" {
			return fmt.Errorf("route with uri %q has no id", r.URI)
		}
		if seenRoutes[r.ID] {
			return fmt.Errorf("duplicate route id %q", r.ID)
		}
		seenRoutes[r.ID] = true
		if !strings.HasPrefix(r.URI, "/") {
			return fmt.Errorf("route %q: uri must be absolute", r.ID)
		}
		if len(r.Methods) == 0 {
			return fmt.Errorf("route %q: at least one method is required", r.ID)
		}
		u, err := url.Parse(r.UpstreamURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("route %q: invalid upstream_url %q", r.ID, r.UpstreamURL)
		}
		if r.Public {
			exempt := strings.TrimSpace(r.AuthExemptionReason) != ""
			if hasAnyPlugin(r.Plugins, authPlugins) == "" && !exempt {
				return fmt.Errorf("route %q is public but has no auth plugin "+
					"(need one of %s, or a documented auth_exemption_reason)",
					r.ID, strings.Join(authPlugins, ", "))
			}
			if exempt {
				// An exempted public route must still pin its callers down.
				if _, ok := r.Plugins["ip-restriction"]; !ok {
					return fmt.Errorf("route %q claims an auth exemption but has "+
						"no ip-restriction plugin to pin its callers", r.ID)
				}
			}
			if hasAnyPlugin(r.Plugins, limitPlugins) == "" {
				return fmt.Errorf("route %q is public but has no rate-limit "+
					"plugin (need one of %s)", r.ID, strings.Join(limitPlugins, ", "))
			}
		}
	}
	seenConsumers := map[string]bool{}
	for _, cons := range c.Consumers {
		if cons.Username == "" {
			return fmt.Errorf("consumer with empty username")
		}
		if seenConsumers[cons.Username] {
			return fmt.Errorf("duplicate consumer %q", cons.Username)
		}
		seenConsumers[cons.Username] = true
		if len(cons.Plugins) == 0 {
			return fmt.Errorf("consumer %q carries no credential plugin", cons.Username)
		}
	}
	return nil
}

// ToRoute converts a spec into the client's Route.
func (r RouteSpec) ToRoute() Route {
	return Route{ID: r.ID, URI: r.URI, Methods: r.Methods,
		UpstreamURL: r.UpstreamURL, Plugins: r.Plugins}
}

// ToConsumer converts a spec into the client's Consumer.
func (c ConsumerSpec) ToConsumer() Consumer {
	return Consumer{Username: c.Username, Plugins: c.Plugins}
}

// MissingRouteIDs returns the declared route ids absent from liveIDs — the
// drift report a PR pipeline surfaces before sync.
func (c *Config) MissingRouteIDs(liveIDs []string) []string {
	live := map[string]bool{}
	for _, id := range liveIDs {
		live[id] = true
	}
	var missing []string
	for _, r := range c.Routes {
		if !live[r.ID] {
			missing = append(missing, r.ID)
		}
	}
	sort.Strings(missing)
	return missing
}

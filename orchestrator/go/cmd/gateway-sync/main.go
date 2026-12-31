// gateway-sync applies the declarative gateway config
// (deploy/gateway/apisix-routes.yaml) to a live APISIX Admin API — the
// GitOps apply step (Cashfree's ADC pattern, platform-native).
//
// Modes:
//
//	gateway-sync -config f.yaml -validate-only          # PR pipeline: lint
//	gateway-sync -config f.yaml -diff                   # PR pipeline: drift report
//	gateway-sync -config f.yaml                         # merge pipeline: apply
//	gateway-sync -config f.yaml -dry-run                # apply, but change nothing
//
// Exit codes: 0 ok / nothing to do; 1 validation or API failure; 2 drift
// found in -diff mode (so CI fails the PR with a readable report).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/munisp/fraudfusion/orchestrator/go/internal/apisix"
)

func main() {
	var (
		configPath   = flag.String("config", "deploy/gateway/apisix-routes.yaml", "declarative gateway config")
		adminURL     = flag.String("admin-url", os.Getenv("APISIX_ADMIN_URL"), "APISIX Admin API URL (or APISIX_ADMIN_URL)")
		apiKey       = flag.String("api-key", os.Getenv("APISIX_ADMIN_KEY"), "APISIX admin key (or APISIX_ADMIN_KEY)")
		validateOnly = flag.Bool("validate-only", false, "validate config and exit (no gateway contact)")
		diff         = flag.Bool("diff", false, "report routes declared but missing on the gateway; exit 2 on drift")
		dryRun       = flag.Bool("dry-run", false, "print what would be applied without changing the gateway")
	)
	flag.Parse()

	cfg, err := apisix.LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config invalid: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("config ok: %d routes, %d consumers\n",
		len(cfg.Routes), len(cfg.Consumers))
	if *validateOnly {
		return
	}

	if *adminURL == "" || *apiKey == "" {
		fmt.Fprintln(os.Stderr, "admin URL and API key required (flags or APISIX_ADMIN_URL/APISIX_ADMIN_KEY)")
		os.Exit(1)
	}
	client, err := apisix.NewClient(*adminURL, *apiKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "client: %v\n", err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if *diff {
		live, err := client.ListRouteIDs(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list live routes: %v\n", err)
			os.Exit(1)
		}
		missing := cfg.MissingRouteIDs(live)
		if len(missing) == 0 {
			fmt.Println("no drift: every declared route exists on the gateway")
			return
		}
		fmt.Printf("drift: %d declared routes missing on the gateway:\n", len(missing))
		for _, id := range missing {
			fmt.Printf("  - %s\n", id)
		}
		os.Exit(2)
	}

	applied := 0
	for _, r := range cfg.Routes {
		if *dryRun {
			fmt.Printf("[dry-run] would upsert route %s (%s %s)\n", r.ID, r.Methods, r.URI)
			continue
		}
		if err := client.CreateRoute(ctx, r.ToRoute()); err != nil {
			fmt.Fprintf(os.Stderr, "apply route %s: %v\n", r.ID, err)
			os.Exit(1)
		}
		applied++
	}
	for _, c := range cfg.Consumers {
		if *dryRun {
			fmt.Printf("[dry-run] would upsert consumer %s\n", c.Username)
			continue
		}
		if err := client.CreateConsumer(ctx, c.ToConsumer()); err != nil {
			fmt.Fprintf(os.Stderr, "apply consumer %s: %v\n", c.Username, err)
			os.Exit(1)
		}
		applied++
	}
	if *dryRun {
		fmt.Println("dry-run complete — no changes made")
		return
	}
	fmt.Printf("applied %d gateway entities\n", applied)
}

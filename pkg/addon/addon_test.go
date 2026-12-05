package addon_test

import (
	"encoding/json"
	"testing"

	"moonwitness-control-plane/pkg/addon"
)

func TestManifestValidationAndDigest(t *testing.T) {
	m := &addon.Manifest{
		APIVersion: addon.ManifestAPIVersion,
		Kind:       addon.ManifestKind,
		Metadata: addon.Metadata{
			ID:      "test-addon",
			Name:    "Test Addon",
			Version: "1.0.0",
		},
		Price:            19.99,
		BillingDimension: "per_month",
		RequiresPlan:     "pro",
		RevenueShare:     0.70,
		Routes: []addon.RouteRule{
			{Path: "/api/test", TargetPort: 8080, AuthClass: "authenticated"},
		},
		Env: []addon.EnvVar{
			{Name: "API_KEY", Required: true, Secret: true},
		},
		HealthChecks: []addon.HealthCheckSpec{
			{Type: "http", Path: "/healthz", Port: 8080, Interval: "10s"},
		},
		UIPanel: &addon.UIPanelSpec{
			Title:      "Test Dashboard",
			Route:      "/addons/test",
			Entrypoint: "/static/test.js",
		},
	}

	if err := m.ValidateBasic(); err != nil {
		t.Fatalf("ValidateBasic failed: %v", err)
	}

	digest, err := m.CalculateDigest()
	if err != nil {
		t.Fatalf("CalculateDigest failed: %v", err)
	}
	if len(digest) != 64 {
		t.Fatalf("expected 64-char hex digest, got %q", digest)
	}

	// Schema byte verification
	schemaBytes := addon.Schema()
	if len(schemaBytes) == 0 {
		t.Fatal("expected embedded schema.json to be non-empty")
	}

	var parsedSchema map[string]any
	if err := json.Unmarshal(schemaBytes, &parsedSchema); err != nil {
		t.Fatalf("failed to unmarshal embedded schema.json: %v", err)
	}
}

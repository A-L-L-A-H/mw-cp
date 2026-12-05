package addon_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"testing"

	"moonwitness-control-plane/internal/addon"
	pkgaddon "moonwitness-control-plane/pkg/addon"
)

func TestRegistry(t *testing.T) {
	reg := addon.NewRegistry()

	m1 := &pkgaddon.Manifest{
		APIVersion: pkgaddon.ManifestAPIVersion,
		Kind:       pkgaddon.ManifestKind,
		Metadata:   pkgaddon.Metadata{ID: "redis", Name: "Redis In-Memory Cache", Version: "7.2.0"},
	}
	a1 := addon.NewManifestAddon(m1)

	if err := reg.Register(a1); err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	// Duplicate registration must fail
	if err := reg.Register(a1); err == nil {
		t.Fatal("expected error on duplicate registration, got nil")
	}

	got, ok := reg.Get("redis")
	if !ok || got.ID() != "redis" {
		t.Fatalf("expected to get redis addon, got %v (ok=%v)", got, ok)
	}

	list := reg.List()
	if len(list) != 1 {
		t.Fatalf("expected 1 addon in list, got %d", len(list))
	}

	if !reg.Unregister("redis") {
		t.Fatal("expected Unregister to return true")
	}
	if _, ok := reg.Get("redis"); ok {
		t.Fatal("expected redis to be unregistered")
	}
}

func TestManifestSigningAndVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey failed: %v", err)
	}

	m := &pkgaddon.Manifest{
		APIVersion: pkgaddon.ManifestAPIVersion,
		Kind:       pkgaddon.ManifestKind,
		Metadata: pkgaddon.Metadata{
			ID:      "postgres-ha",
			Name:    "PostgreSQL High Availability",
			Version: "16.1.0",
		},
		Price:            49.00,
		BillingDimension: "per_month",
		RequiresPlan:     "business",
		RevenueShare:     0.80,
		Env: []pkgaddon.EnvVar{
			{Name: "POSTGRES_PASSWORD", Required: true, Secret: true},
		},
	}

	// 1. Sign manifest
	if err := addon.SignManifest(m, priv); err != nil {
		t.Fatalf("SignManifest failed: %v", err)
	}
	if m.Digest == "" || m.Signature == "" {
		t.Fatal("expected Digest and Signature to be populated")
	}

	// 2. Verify valid manifest with trusted pub key
	os.Unsetenv("MW_DEV_UNSIGNED_ADDONS")
	if err := addon.VerifyManifest(m, pub); err != nil {
		t.Fatalf("VerifyManifest with trusted pub key failed: %v", err)
	}

	// 3. Verify valid manifest using embedded public key
	if err := addon.VerifyManifest(m, nil); err != nil {
		t.Fatalf("VerifyManifest with embedded pub key failed: %v", err)
	}

	// 4. Tampering test: modify a field -> digest mismatch
	mTampered := *m
	mTampered.Price = 0.00 // Malicious modification
	if err := addon.VerifyManifest(&mTampered, pub); err == nil {
		t.Fatal("expected VerifyManifest to fail on tampered manifest, got nil")
	}

	// 5. Unsigned manifest in production mode -> error
	mUnsigned := *m
	mUnsigned.Signature = ""
	mUnsigned.Digest = ""
	if err := addon.VerifyManifest(&mUnsigned, pub); err == nil {
		t.Fatal("expected VerifyManifest to fail on unsigned manifest, got nil")
	}

	// 6. Unsigned manifest in dev mode (MW_DEV_UNSIGNED_ADDONS=1) -> allowed
	os.Setenv("MW_DEV_UNSIGNED_ADDONS", "1")
	defer os.Unsetenv("MW_DEV_UNSIGNED_ADDONS")
	if err := addon.VerifyManifest(&mUnsigned, pub); err != nil {
		t.Fatalf("expected VerifyManifest to allow unsigned in dev mode, got: %v", err)
	}
}

func TestManifestAddonLifecycleAndAutoRollback(t *testing.T) {
	ctx := context.Background()

	m := &pkgaddon.Manifest{
		APIVersion: pkgaddon.ManifestAPIVersion,
		Kind:       pkgaddon.ManifestKind,
		Metadata: pkgaddon.Metadata{
			ID:      "minio-storage",
			Name:    "MinIO Object Store",
			Version: "1.0.0",
		},
		Env: []pkgaddon.EnvVar{
			{Name: "ROOT_USER", Required: true},
			{Name: "ROOT_PASSWORD", Required: true, Secret: true},
		},
	}

	a := addon.NewManifestAddon(m)

	// Validate missing env
	res, err := a.Validate(ctx, map[string]string{"ROOT_USER": "admin"})
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if res.Valid {
		t.Fatal("expected validation to fail when ROOT_PASSWORD is missing")
	}

	// Install with full config
	cfg := map[string]string{
		"ROOT_USER":     "admin",
		"ROOT_PASSWORD": "supersecretpassword",
	}
	if err := a.Install(ctx, cfg); err != nil {
		t.Fatalf("Install failed: %v", err)
	}

	// Successful upgrade
	cfgV2 := copyMap(cfg)
	cfgV2["MAX_BUCKETS"] = "100"
	if err := a.Upgrade(ctx, "1.0.0", "1.1.0", cfgV2); err != nil {
		t.Fatalf("Upgrade failed: %v", err)
	}
	if a.Version() != "1.1.0" {
		t.Fatalf("expected active version 1.1.0, got %s", a.Version())
	}

	// Simulated failure during upgrade -> auto-rollback
	a.SetHealthFailure(true)
	err = a.Upgrade(ctx, "1.1.0", "2.0.0", cfgV2)
	if err == nil {
		t.Fatal("expected upgrade to fail due to health gate")
	}
	// Verify that version was automatically rolled back to 1.1.0
	if a.Version() != "1.1.0" {
		t.Fatalf("expected auto-rollback to restore version 1.1.0, got %s", a.Version())
	}

	// Uninstall
	if err := a.Uninstall(ctx, true); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
}

func copyMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

package ent_test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"moonwitness-control-plane/ent"
	"moonwitness-control-plane/ent/app"
	"moonwitness-control-plane/ent/enttest"
	"moonwitness-control-plane/ent/evidenceevent"
	"moonwitness-control-plane/ent/plan"
	"moonwitness-control-plane/ent/tenant"
	"moonwitness-control-plane/ent/usageevent"
	"moonwitness-control-plane/internal/auth"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	_ "modernc.org/sqlite"
)

func openPrivacyTestClient(t *testing.T) *ent.Client {
	t.Helper()
	dsn := fmt.Sprintf("file:privacy-%d?mode=memory&cache=shared&_pragma=foreign_keys(1)", time.Now().UnixNano())
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	drv := entsql.OpenDB(dialect.SQLite, sqlDB)
	return enttest.NewClient(t, enttest.WithOptions(ent.Driver(drv)))
}

func viewerContext(v auth.Viewer) context.Context {
	return auth.WithViewer(context.Background(), v)
}

func requireDenied(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected operation to be denied")
	}
}

func TestRuntimePrivacyAndAppendOnly(t *testing.T) {
	client := openPrivacyTestClient(t)
	defer client.Close()

	system := auth.Viewer{
		Subject:   "bootstrap-system",
		IsSystem:  true,
		AuthClass: auth.AccessPrivileged,
	}
	syctx := viewerContext(system)

	// Missing Viewer is denied for tenant-scoped and policy-controlled queries.
	if _, err := client.App.Query().All(context.Background()); err == nil {
		t.Fatal("missing Viewer app query was allowed")
	}
	if _, err := client.Plan.Query().All(context.Background()); err == nil {
		t.Fatal("missing Viewer plan query was allowed")
	}
	if _, err := client.SetupToken.Query().All(context.Background()); err == nil {
		t.Fatal("missing Viewer setup-token query was allowed")
	}

	// System bootstrap creates tenants and representative resources.
	tenantA, err := client.Tenant.Create().
		SetID("tenant-a").SetName("Tenant A").SetSlug("tenant-a").
		SetPlanTier(tenant.PlanTierPro).SetStatus(tenant.StatusActive).Save(syctx)
	if err != nil {
		t.Fatalf("system create tenant A: %v", err)
	}
	tenantB, err := client.Tenant.Create().
		SetID("tenant-b").SetName("Tenant B").SetSlug("tenant-b").
		SetPlanTier(tenant.PlanTierStarter).SetStatus(tenant.StatusActive).Save(syctx)
	if err != nil {
		t.Fatalf("system create tenant B: %v", err)
	}

	appA, err := client.App.Create().SetTenantID(tenantA.ID).
		SetSlug("app-a").SetName("App A").Save(syctx)
	if err != nil {
		t.Fatalf("system create app A: %v", err)
	}
	appB, err := client.App.Create().SetTenantID(tenantB.ID).
		SetSlug("app-b").SetName("App B").Save(syctx)
	if err != nil {
		t.Fatalf("system create app B: %v", err)
	}

	planA, err := client.Plan.Create().
		SetSlug("privacy-plan").SetName("Privacy Plan").
		SetTier(plan.TierPro).SetStatus(plan.StatusActive).Save(syctx)
	if err != nil {
		t.Fatalf("system create plan: %v", err)
	}

	setupToken, err := client.SetupToken.Create().
		SetTokenHash("bootstrap-token-hash").
		SetExpiresAt(time.Now().Add(time.Hour)).Save(syctx)
	if err != nil {
		t.Fatalf("system create setup token: %v", err)
	}

	viewerA := auth.Viewer{
		Subject:   "user-a",
		TenantID:  tenantA.ID,
		Role:      "admin",
		PlanTier:  "pro",
		AuthClass: auth.AccessAuthenticated,
	}
	ctxA := viewerContext(viewerA)

	// Tenant A sees only tenant A rows for tenant-scoped entities.
	appsA, err := client.App.Query().All(ctxA)
	if err != nil {
		t.Fatalf("tenant A app query: %v", err)
	}
	if len(appsA) != 1 || appsA[0].ID != appA.ID || appsA[0].TenantID != tenantA.ID {
		t.Fatalf("tenant A app isolation mismatch: %+v", appsA)
	}

	tenantsA, err := client.Tenant.Query().All(ctxA)
	if err != nil {
		t.Fatalf("tenant A tenant query: %v", err)
	}
	for _, got := range tenantsA {
		if got.ID == tenantB.ID {
			t.Fatal("tenant A viewer saw tenant B tenant record")
		}
	}

	// An explicit cross-tenant mutation and a filter-based update/delete cannot reach tenant B.
	if _, err := client.App.Create().SetTenantID(tenantB.ID).
		SetSlug("cross-create").SetName("Cross Create").Save(ctxA); err == nil {
		t.Fatal("cross-tenant app create was allowed")
	}

	if _, err := client.App.Update().Where(app.ID(appB.ID)).
		SetTenantID(tenantB.ID).SetName("hacked").Save(ctxA); err == nil {
		t.Fatal("cross-tenant app update was allowed")
	}

	if _, err := client.App.UpdateOne(appB).SetName("hacked").Save(ctxA); err == nil {
		// A privacy-filtered UpdateOne may return not found; verify the row remained unchanged.
	}
	gotAppB, err := client.App.Get(syctx, appB.ID)
	if err != nil {
		t.Fatalf("system read app B: %v", err)
	}
	if gotAppB.Name != "App B" {
		t.Fatalf("tenant B app was modified: %q", gotAppB.Name)
	}

	if _, err := client.App.Delete().Where(app.ID(appB.ID)).Exec(ctxA); err != nil {
		// Tenant isolation errors are acceptable; a successful zero-row delete is also acceptable.
	}
	if _, err := client.App.Get(syctx, appB.ID); err != nil {
		t.Fatalf("tenant B app was deleted: %v", err)
	}

	// Tenant entity mutations and tenant-B updates/deletes remain isolated.
	if _, err := client.Tenant.Update().Where(tenant.ID(tenantB.ID)).
		SetName("hacked").Save(ctxA); err == nil {
		// Verify instead of assuming the policy implementation reports an error for no rows.
	}
	if _, err := client.Tenant.Delete().Where(tenant.ID(tenantB.ID)).Exec(ctxA); err != nil {
		// Filtered or denied deletion is acceptable.
	}
	gotTenantB, err := client.Tenant.Get(syctx, tenantB.ID)
	if err != nil {
		t.Fatalf("tenant B tenant record disappeared: %v", err)
	}
	if gotTenantB.Name != "Tenant B" {
		t.Fatalf("tenant B tenant record was modified: %q", gotTenantB.Name)
	}

	// Plan catalog permits authenticated reads and restricts every mutation to system viewers.
	plansA, err := client.Plan.Query().All(ctxA)
	if err != nil {
		t.Fatalf("authenticated plan query: %v", err)
	}
	if len(plansA) == 0 {
		t.Fatal("authenticated plan query returned no plans")
	}
	if _, err := client.Plan.Create().SetSlug("denied-plan").SetName("Denied Plan").Save(ctxA); err == nil {
		t.Fatal("non-system viewer plan create was allowed")
	}
	if _, err := client.Plan.Update().Where(plan.ID(planA.ID)).SetName("hacked").Save(ctxA); err == nil {
		t.Fatal("non-system viewer plan update was allowed")
	}
	if _, err := client.Plan.Delete().Where(plan.ID(planA.ID)).Exec(ctxA); err == nil {
		// Verify the catalog row still exists after the mutation attempt.
	}
	if _, err := client.Plan.Get(syctx, planA.ID); err != nil {
		t.Fatalf("non-system viewer deleted plan or plan policy returned no row: %v", err)
	}

	// SetupToken requires a system or setup-class viewer.
	setupViewer := auth.Viewer{Subject: "setup", AuthClass: auth.AccessSetup}
	setupCtx := viewerContext(setupViewer)
	if _, err := client.SetupToken.Query().All(setupCtx); err != nil {
		t.Fatalf("setup viewer cannot query setup tokens: %v", err)
	}
	if _, err := client.SetupToken.Create().SetTokenHash("setup-viewer-hash").
		SetExpiresAt(time.Now().Add(time.Hour)).Save(setupCtx); err != nil {
		t.Fatalf("setup viewer cannot create setup token: %v", err)
	}
	if _, err := client.SetupToken.Query().All(ctxA); err == nil {
		t.Fatal("ordinary authenticated viewer queried setup tokens")
	}
	if _, err := client.SetupToken.Create().SetTokenHash("ordinary-denied-hash").
		SetExpiresAt(time.Now().Add(time.Hour)).Save(ctxA); err == nil {
		t.Fatal("ordinary authenticated viewer created setup token")
	}
	if _, err := client.SetupToken.Query().All(syctx); err != nil {
		t.Fatalf("system viewer cannot query setup tokens: %v", err)
	}
	_ = setupToken

	// UsageEvent and EvidenceEvent are append-only: create, then reject update and delete.
	usage, err := client.UsageEvent.Create().SetTenantID(tenantA.ID).
		SetDimension("api.requests").SetQuantity(1).
		SetCorrelationID("usage-correlation").Save(ctxA)
	if err != nil {
		t.Fatalf("tenant A create usage event: %v", err)
	}
	requireDenied(t, func() error {
		_, err := client.UsageEvent.UpdateOne(usage).SetQuantity(99).Save(ctxA)
		return err
	}())
	if _, err := client.UsageEvent.Update().Where(usageevent.ID(usage.ID)).SetQuantity(99).Save(ctxA); err == nil {
		t.Fatal("usage event bulk update was allowed")
	}
	if _, err := client.UsageEvent.Delete().Where(usageevent.ID(usage.ID)).Exec(ctxA); err == nil {
		t.Fatal("usage event delete was allowed")
	}

	evidence, err := client.EvidenceEvent.Create().SetTenantID(tenantA.ID).
		SetAction("deployment.created").SetCorrelationID("evidence-correlation").Save(ctxA)
	if err != nil {
		t.Fatalf("tenant A create evidence event: %v", err)
	}
	requireDenied(t, func() error {
		_, err := client.EvidenceEvent.UpdateOne(evidence).SetAction("tampered").Save(ctxA)
		return err
	}())
	if _, err := client.EvidenceEvent.Update().Where(evidenceevent.ID(evidence.ID)).SetAction("tampered").Save(ctxA); err == nil {
		t.Fatal("evidence event bulk update was allowed")
	}
	if _, err := client.EvidenceEvent.Delete().Where(evidenceevent.ID(evidence.ID)).Exec(ctxA); err == nil {
		t.Fatal("evidence event delete was allowed")
	}

	// Even system viewers cannot mutate append-only event records.
	if _, err := client.UsageEvent.UpdateOne(usage).SetQuantity(100).Save(syctx); err == nil {
		t.Fatal("system viewer updated usage event")
	}
	if err := client.EvidenceEvent.DeleteOne(evidence).Exec(syctx); err == nil {
		t.Fatal("system viewer deleted evidence event")
	}
}

func TestCrossTenantMutationIsolation(t *testing.T) {
	client := openPrivacyTestClient(t)
	defer client.Close()

	system := auth.Viewer{Subject: "bootstrap-system", IsSystem: true, AuthClass: auth.AccessPrivileged}
	syctx := viewerContext(system)

	tenantA, err := client.Tenant.Create().
		SetID("isolation-tenant-a").SetName("Isolation Tenant A").SetSlug("isolation-tenant-a").
		SetPlanTier(tenant.PlanTierPro).SetStatus(tenant.StatusActive).Save(syctx)
	if err != nil {
		t.Fatalf("system create tenant A: %v", err)
	}
	tenantB, err := client.Tenant.Create().
		SetID("isolation-tenant-b").SetName("Isolation Tenant B").SetSlug("isolation-tenant-b").
		SetPlanTier(tenant.PlanTierStarter).SetStatus(tenant.StatusActive).Save(syctx)
	if err != nil {
		t.Fatalf("system create tenant B: %v", err)
	}

	appA, err := client.App.Create().SetTenantID(tenantA.ID).
		SetSlug("isolation-app-a").SetName("Isolation App A").Save(syctx)
	if err != nil {
		t.Fatalf("system create app A: %v", err)
	}
	appB, err := client.App.Create().SetTenantID(tenantB.ID).
		SetSlug("isolation-app-b").SetName("Isolation App B").Save(syctx)
	if err != nil {
		t.Fatalf("system create app B: %v", err)
	}

	ctxA := viewerContext(auth.Viewer{
		Subject:   "isolation-user-a",
		TenantID:  tenantA.ID,
		Role:      "admin",
		PlanTier:  "pro",
		AuthClass: auth.AccessAuthenticated,
	})

	t.Run("cross tenant create denied", func(t *testing.T) {
		_, err := client.App.Create().SetTenantID(tenantB.ID).
			SetSlug("isolation-cross-create").SetName("Isolation Cross Create").Save(ctxA)
		requireDenied(t, err)
	})

	t.Run("cross tenant update field denied", func(t *testing.T) {
		_, err := client.App.Update().Where(app.ID(appA.ID)).
			SetTenantID(tenantB.ID).SetName("tampered").Save(ctxA)
		requireDenied(t, err)

		got, err := client.App.Get(syctx, appA.ID)
		if err != nil {
			t.Fatalf("system read app A: %v", err)
		}
		if got.TenantID != tenantA.ID || got.Name != "Isolation App A" {
			t.Fatalf("tenant A app changed by cross-tenant update: %+v", got)
		}
	})

	t.Run("other tenant update denied or filtered", func(t *testing.T) {
		count, err := client.App.Update().Where(app.ID(appB.ID)).SetName("tampered").Save(ctxA)
		if err == nil && count != 0 {
			t.Fatalf("cross-tenant app bulk update modified %d rows", count)
		}
		if _, err := client.App.UpdateOne(appB).SetName("tampered").Save(ctxA); err == nil {
			// Privacy-filtered UpdateOne may return not found; row integrity is checked below.
		}

		got, err := client.App.Get(syctx, appB.ID)
		if err != nil {
			t.Fatalf("system read app B: %v", err)
		}
		if got.Name != "Isolation App B" || got.TenantID != tenantB.ID {
			t.Fatalf("tenant B app changed by tenant A mutation: %+v", got)
		}
	})

	t.Run("other tenant delete denied or filtered", func(t *testing.T) {
		_ = client.App.DeleteOne(appB).Exec(ctxA)
		if deleteCount, deleteErr := client.App.Delete().Where(app.ID(appB.ID)).Exec(ctxA); deleteErr == nil && deleteCount != 0 {
			t.Fatalf("cross-tenant app bulk delete modified %d rows", deleteCount)
		}

		if _, err := client.App.Get(syctx, appB.ID); err != nil {
			t.Fatalf("tenant B app was deleted by tenant A: %v", err)
		}
	})
}

func TestAppendOnlyMutationBlocking(t *testing.T) {
	client := openPrivacyTestClient(t)
	defer client.Close()

	system := auth.Viewer{Subject: "bootstrap-system", IsSystem: true, AuthClass: auth.AccessPrivileged}
	syctx := viewerContext(system)

	tenantA, err := client.Tenant.Create().
		SetID("append-tenant-a").SetName("Append Tenant A").SetSlug("append-tenant-a").
		SetPlanTier(tenant.PlanTierPro).SetStatus(tenant.StatusActive).Save(syctx)
	if err != nil {
		t.Fatalf("system create tenant A: %v", err)
	}

	ctxA := viewerContext(auth.Viewer{
		Subject:   "append-user-a",
		TenantID:  tenantA.ID,
		Role:      "admin",
		PlanTier:  "pro",
		AuthClass: auth.AccessAuthenticated,
	})

	usage, err := client.UsageEvent.Create().SetTenantID(tenantA.ID).
		SetDimension("api.requests").SetQuantity(7).
		SetCorrelationID("append-usage-correlation").Save(ctxA)
	if err != nil {
		t.Fatalf("tenant A create usage event: %v", err)
	}

	evidence, err := client.EvidenceEvent.Create().SetTenantID(tenantA.ID).
		SetAction("deployment.created").SetCorrelationID("append-evidence-correlation").Save(ctxA)
	if err != nil {
		t.Fatalf("tenant A create evidence event: %v", err)
	}

	t.Run("usage update denied", func(t *testing.T) {
		_, err := client.UsageEvent.UpdateOne(usage).SetQuantity(99).Save(ctxA)
		requireDenied(t, err)
		_, err = client.UsageEvent.Update().Where(usageevent.ID(usage.ID)).SetQuantity(99).Save(ctxA)
		requireDenied(t, err)
	})

	t.Run("usage delete denied", func(t *testing.T) {
		err := client.UsageEvent.DeleteOne(usage).Exec(ctxA)
		requireDenied(t, err)
		delCount, delErr := client.UsageEvent.Delete().Where(usageevent.ID(usage.ID)).Exec(ctxA)
		if delErr != nil {
			requireDenied(t, delErr)
		} else if delCount != 0 {
			t.Fatalf("usage event bulk delete modified %d rows", delCount)
		}
	})

	t.Run("evidence update denied", func(t *testing.T) {
		_, err := client.EvidenceEvent.UpdateOne(evidence).SetAction("tampered").Save(ctxA)
		requireDenied(t, err)
		_, err = client.EvidenceEvent.Update().Where(evidenceevent.ID(evidence.ID)).SetAction("tampered").Save(ctxA)
		requireDenied(t, err)
	})

	t.Run("evidence delete denied", func(t *testing.T) {
		err := client.EvidenceEvent.DeleteOne(evidence).Exec(ctxA)
		requireDenied(t, err)
		delCount, delErr := client.EvidenceEvent.Delete().Where(evidenceevent.ID(evidence.ID)).Exec(ctxA)
		if delErr != nil {
			requireDenied(t, delErr)
		} else if delCount != 0 {
			t.Fatalf("evidence event bulk delete modified %d rows", delCount)
		}
	})

	t.Run("system mutation denied", func(t *testing.T) {
		_, err := client.UsageEvent.UpdateOne(usage).SetQuantity(100).Save(syctx)
		requireDenied(t, err)
		err = client.EvidenceEvent.DeleteOne(evidence).Exec(syctx)
		requireDenied(t, err)
	})

	gotUsage, err := client.UsageEvent.Get(syctx, usage.ID)
	if err != nil {
		t.Fatalf("usage event disappeared: %v", err)
	}
	if gotUsage.Quantity != 7 {
		t.Fatalf("usage event was mutated: quantity=%d", gotUsage.Quantity)
	}

	gotEvidence, err := client.EvidenceEvent.Get(syctx, evidence.ID)
	if err != nil {
		t.Fatalf("evidence event disappeared: %v", err)
	}
	if gotEvidence.Action != "deployment.created" {
		t.Fatalf("evidence event was mutated: action=%q", gotEvidence.Action)
	}
}

package airuntime

import (
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestUsageSummaryAggregatesTokensAndCost(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	store := newUsageStore()
	store.clock = func() time.Time { return now }

	store.recordRequest(false)
	store.recordAttempt(usageRecord{promptTokens: 10, completionTokens: 4, spendUSD: 0.001, costKnown: true})
	store.recordRequest(false)
	store.recordAttempt(usageRecord{promptTokens: 20, completionTokens: 8, spendUSD: 0.002, costKnown: true})
	store.recordRequest(true)

	got := store.summary(24)
	if !got.Available || got.WindowHours != 24 {
		t.Fatalf("unexpected envelope: %+v", got)
	}
	if got.Requests != 3 || got.Successful != 2 || got.Failed != 1 {
		t.Fatalf("unexpected counts: %+v", got)
	}
	if got.PromptTokens != 30 || got.CompletionTokens != 12 {
		t.Fatalf("unexpected tokens: %+v", got)
	}
	if !got.CostKnown || got.SpendUSD != 0.003 {
		t.Fatalf("unexpected cost: %+v", got)
	}
	if got.Persistent {
		t.Fatal("usage must not claim to survive a restart")
	}
}

func TestUsageSummaryWindowAndUnknownCost(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	store := newUsageStore()
	current := now
	store.clock = func() time.Time { return current }

	store.recordRequest(false)
	store.recordAttempt(usageRecord{promptTokens: 7})
	current = now.Add(-48 * time.Hour)
	store.recordRequest(false)
	store.recordAttempt(usageRecord{promptTokens: 99, spendUSD: 5, costKnown: true})
	current = now

	last24 := store.summary(24)
	if last24.Requests != 1 || last24.PromptTokens != 7 {
		t.Fatalf("24h window includes stale records: %+v", last24)
	}
	if last24.CostKnown || last24.SpendUSD != 0 {
		t.Fatalf("a request without a price must not be reported as free: %+v", last24)
	}

	all := store.summary(72)
	if all.Requests != 2 || all.SpendUSD != 5 {
		t.Fatalf("72h window = %+v", all)
	}
}

// Bifrost fires PostLLMHook once per fallback attempt. A request served after
// one failed attempt must still be one request, with tokens from the attempt
// that actually answered.
func TestUsageCountsRequestsSeparatelyFromAttempts(t *testing.T) {
	store := newUsageStore()
	store.recordRequest(false)
	store.recordAttempt(usageRecord{failed: true})
	store.recordAttempt(usageRecord{promptTokens: 4, completionTokens: 2, spendUSD: 0.01, costKnown: true})

	got := store.summary(24)
	if got.Requests != 1 || got.Successful != 1 || got.Failed != 0 {
		t.Fatalf("fallback attempts inflated the request count: %+v", got)
	}
	if got.PromptTokens != 4 || got.CompletionTokens != 2 || got.SpendUSD != 0.01 {
		t.Fatalf("attempt accounting was lost: %+v", got)
	}
}

func TestUsageSummaryClampsWindowToRetention(t *testing.T) {
	store := newUsageStore()
	if got := store.summary(10_000).WindowHours; got != int(usageRetention/time.Hour) {
		t.Fatalf("window_hours = %d, want %d", got, int(usageRetention/time.Hour))
	}
	if got := store.summary(0).WindowHours; got != 24 {
		t.Fatalf("default window = %d, want 24", got)
	}
}

func TestUsageStorePrunesOldAndExcessRecords(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	current := now
	store := newUsageStore()
	store.clock = func() time.Time { return current }

	current = now.Add(-usageRetention - time.Hour)
	store.recordAttempt(usageRecord{promptTokens: 1})
	store.recordRequest(false)
	current = now
	store.recordAttempt(usageRecord{promptTokens: 2})
	store.recordRequest(false)
	if got := store.summary(24 * 90); got.Requests != 1 || got.PromptTokens != 2 {
		t.Fatalf("stale record was not pruned: %+v", got)
	}

	store.requests = nil
	store.attempts = nil
	for i := 0; i < maxUsageRecords+10; i++ {
		store.recordRequest(false)
	}
	if len(store.requests) != maxUsageRecords {
		t.Fatalf("requests = %d, want %d", len(store.requests), maxUsageRecords)
	}
}

func TestUsagePluginRecordsWithoutMutating(t *testing.T) {
	store := newUsageStore()
	plugin := &usagePlugin{store: store}
	if plugin.GetName() == "" {
		t.Fatal("plugin needs a name")
	}
	if err := plugin.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}

	req := &schemas.BifrostRequest{}
	gotReq, short, err := plugin.PreLLMHook(nil, req)
	if err != nil || short != nil || gotReq != req {
		t.Fatalf("PreLLMHook changed the request: req=%p short=%v err=%v", gotReq, short, err)
	}
	if err := plugin.PreRequestHook(nil, req); err != nil {
		t.Fatalf("PreRequestHook: %v", err)
	}

	resp := &schemas.BifrostResponse{
		ChatResponse: &schemas.BifrostChatResponse{
			Usage: &schemas.BifrostLLMUsage{
				PromptTokens:     11,
				CompletionTokens: 3,
				Cost:             &schemas.BifrostCost{TotalCost: 0.25},
			},
		},
	}
	gotResp, gotErr, err := plugin.PostLLMHook(nil, resp, nil)
	if err != nil || gotResp != resp || gotErr != nil {
		t.Fatalf("PostLLMHook changed the response: %v %v %v", gotResp, gotErr, err)
	}
	// The HTTP layer records one top-level request; the hook records attempts.
	store.recordRequest(false)
	got := store.summary(24)
	if got.Requests != 1 || got.PromptTokens != 11 || got.SpendUSD != 0.25 || !got.CostKnown {
		t.Fatalf("plugin did not record usage: %+v", got)
	}

	plugin.PostLLMHook(nil, nil, &schemas.BifrostError{})
	store.recordRequest(true)
	got = store.summary(24)
	if got.Requests != 2 || got.Failed != 1 || got.Successful != 1 {
		t.Fatalf("error was not recorded as a failure: %+v", got)
	}
}

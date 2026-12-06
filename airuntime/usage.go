package airuntime

import (
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// Usage accounting lives in the runtime, next to the provider call that
// produces the numbers. Bifrost reports tokens and — for providers that
// publish a price — a per-request cost in its response; an LLMPlugin records
// both in PostLLMHook. CP never duplicates this logic, it just forwards the
// summary.
//
// The store is in-memory and bounded on purpose. The AI runtime owns no
// database and should not acquire one for a dashboard: a restart resets the
// counters, which is stated in the API response (`persistent: false`).
// Retention covers the widest window CP can request (90 days).

const (
	usageRetention  = 90 * 24 * time.Hour
	maxUsageRecords = 100_000
)

// A request is one call CP made to the runtime; an attempt is one provider
// call Bifrost made to serve it. A request with fallbacks produces several
// attempts (PostLLMHook is per-attempt), so the two are counted separately:
// the dashboard asks for requests, while tokens and cost come from attempts.
type usageRecord struct {
	at               time.Time
	failed           bool
	promptTokens     int
	completionTokens int
	spendUSD         float64
	costKnown        bool
}

// usageSummary is the wire shape shared by the runtime and CP.
type usageSummary struct {
	Available        bool    `json:"available"`
	WindowHours      int     `json:"window_hours"`
	Requests         int     `json:"requests"`
	Successful       int     `json:"successful"`
	Failed           int     `json:"failed"`
	PromptTokens     int     `json:"prompt_tokens"`
	CompletionTokens int     `json:"completion_tokens"`
	SpendUSD         float64 `json:"spend_usd"`
	// CostKnown is false when no provider in the window reported a price.
	// A zero spend then means "unknown", not "free".
	CostKnown  bool `json:"cost_known"`
	Persistent bool `json:"persistent"`
}

type usageStore struct {
	mu       sync.Mutex
	requests []usageRecord
	attempts []usageRecord
	clock    func() time.Time
}

func newUsageStore() *usageStore {
	return &usageStore{clock: time.Now}
}

func (u *usageStore) recordRequest(failed bool) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.requests = append(u.requests, usageRecord{at: u.clock(), failed: failed})
	u.pruneLocked()
}

func (u *usageStore) recordAttempt(record usageRecord) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	record.at = u.clock()
	u.attempts = append(u.attempts, record)
	u.pruneLocked()
}

func pruneRecords(records []usageRecord, now time.Time) []usageRecord {
	cutoff := now.Add(-usageRetention)
	first := 0
	for first < len(records) && records[first].at.Before(cutoff) {
		first++
	}
	if first > 0 {
		copy(records, records[first:])
		records = records[:len(records)-first]
	}
	if len(records) > maxUsageRecords {
		records = records[len(records)-maxUsageRecords:]
	}
	return records
}

func (u *usageStore) pruneLocked() {
	now := u.clock()
	u.requests = pruneRecords(u.requests, now)
	u.attempts = pruneRecords(u.attempts, now)
}

// summary aggregates the records inside the requested window. hours is
// clamped to the retention period so a client cannot ask for a window that
// would silently under-count and look accurate.
func (u *usageStore) summary(hours int) usageSummary {
	if hours <= 0 {
		hours = 24
	}
	if hours > int(usageRetention/time.Hour) {
		hours = int(usageRetention / time.Hour)
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	out := usageSummary{Available: true, WindowHours: hours}
	cutoff := u.clock().Add(-time.Duration(hours) * time.Hour)
	for _, record := range u.requests {
		if record.at.Before(cutoff) {
			continue
		}
		out.Requests++
		if record.failed {
			out.Failed++
		} else {
			out.Successful++
		}
	}
	// Tokens and cost are per provider attempt so a fallback chain is billed
	// exactly once for the attempt that actually ran.
	for _, record := range u.attempts {
		if record.at.Before(cutoff) {
			continue
		}
		out.PromptTokens += record.promptTokens
		out.CompletionTokens += record.completionTokens
		if record.costKnown {
			out.CostKnown = true
			out.SpendUSD += record.spendUSD
		}
	}
	return out
}

// usagePlugin is the Bifrost hook that feeds the store. It is read-only with
// respect to the request: a failing accounting hook must never change what
// the provider sees.
type usagePlugin struct {
	store *usageStore
}

func (*usagePlugin) GetName() string { return "mw-usage" }
func (*usagePlugin) Cleanup() error  { return nil }

func (*usagePlugin) PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func (_ *usagePlugin) PreLLMHook(_ *schemas.BifrostContext, req *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	return req, nil, nil
}

func (p *usagePlugin) PostLLMHook(_ *schemas.BifrostContext, resp *schemas.BifrostResponse, berr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	record := usageRecord{failed: berr != nil}
	if resp != nil && resp.ChatResponse != nil && resp.ChatResponse.Usage != nil {
		usage := resp.ChatResponse.Usage
		record.promptTokens = usage.PromptTokens
		record.completionTokens = usage.CompletionTokens
		if usage.Cost != nil {
			record.costKnown = true
			record.spendUSD = usage.Cost.TotalCost
		}
	}
	p.store.recordAttempt(record)
	return resp, berr, nil
}

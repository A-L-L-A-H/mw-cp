package controlplane

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"moonwitness-control-plane/ent"
	"moonwitness-control-plane/ent/customdomain"
	"moonwitness-control-plane/internal/auth"
)

// CaddyReconciler reconciles Caddy routes with verified CustomDomain entities.
type CaddyReconciler struct {
	client     *ent.Client
	caddyAdmin string
	httpClient *http.Client
	now        func() time.Time
	lastKnown  map[string]string // domain -> route fingerprint
	mu         sync.Mutex
	lastErr    error
	lastOK     bool
	lastRun    time.Time
}

// CaddyRoute represents a Caddy route entry.
type CaddyRoute struct {
	Match    []map[string]any `json:"match"`
	Handle   []map[string]any `json:"handle"`
	Terminal bool             `json:"terminal,omitempty"`
}

// NewCaddyReconciler creates a new CaddyReconciler.
func NewCaddyReconciler(client *ent.Client, caddyAdminURL string) *CaddyReconciler {
	return &CaddyReconciler{
		client:     client,
		caddyAdmin: strings.TrimRight(caddyAdminURL, "/"),
		httpClient: &http.Client{Timeout: 10 * time.Second},
		now:        time.Now,
		lastKnown:  make(map[string]string),
	}
}

// SetNowFunc allows injecting a time function for testing.
func (r *CaddyReconciler) SetNowFunc(f func() time.Time) {
	r.now = f
}

// Reconcile fetches verified domains from Ent, builds the desired route set,
// diffs against Caddy's current config, and applies changes if needed.
// Returns true if a change was applied, false if no change needed, error on failure.
func (r *CaddyReconciler) Reconcile(ctx context.Context) (bool, error) {
	// Reconciliation is an admin-level control-plane operation that manages the
	// route set for every tenant, so it reads the source of truth with an
	// explicit system scope instead of inheriting a single tenant's viewer.
	ctx = auth.WithViewer(ctx, auth.Viewer{IsSystem: true, Subject: "system", Role: "owner"})

	// 1. Fetch verified domains from Ent
	domains, err := r.client.CustomDomain.Query().
		Where(customdomain.StatusEQ(customdomain.StatusVerified)).
		WithApp().
		All(ctx)
	if err != nil {
		return false, fmt.Errorf("query verified domains: %w", err)
	}

	// 2. Build desired routes
	desired := r.buildDesiredRoutes(domains)

	// 3. Get current Caddy config
	current, err := r.getCaddyConfig(ctx)
	if err != nil {
		r.recordResult(false, err)
		return false, fmt.Errorf("get caddy config: %w", err)
	}

	// 4. Extract current routes for our domains
	currentRoutes := r.extractRelevantRoutes(current)

	// 5. Diff
	if r.routesEqual(desired, currentRoutes) {
		r.recordResult(true, nil)
		return false, nil // No change needed
	}

	// 6. Build full config with our routes merged
	fullConfig := r.mergeRoutes(current, desired)

	// 7. POST to Caddy /load
	if err := r.postCaddyConfig(ctx, fullConfig); err != nil {
		r.recordResult(false, err)
		return false, fmt.Errorf("post caddy config: %w", err)
	}

	// 8. Update last known
	r.lastKnown = r.computeFingerprints(desired)
	r.recordResult(true, nil)

	return true, nil
}

// recordResult stores the outcome of the last reconciliation attempt so the
// health endpoint can report an honest caddyReconcile state.
func (r *CaddyReconciler) recordResult(ok bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastOK = ok
	r.lastErr = err
	r.lastRun = r.now()
}

// LastResult reports the outcome of the most recent reconciliation attempt.
func (r *CaddyReconciler) LastResult() (ok bool, ran bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastOK, !r.lastRun.IsZero(), r.lastErr
}

// ReconcileOnce is a convenience for one-shot reconciliation (e.g., on domain status change).
func (r *CaddyReconciler) ReconcileOnce(ctx context.Context) error {
	_, err := r.Reconcile(ctx)
	return err
}

func (r *CaddyReconciler) buildDesiredRoutes(domains []*ent.CustomDomain) []CaddyRoute {
	var routes []CaddyRoute
	for _, d := range domains {
		if d.Edges.App == nil {
			continue
		}
		// Build route matching this domain, proxying to app's upstream
		upstream := fmt.Sprintf("http://%s:%d", d.Edges.App.Slug, d.Edges.App.Port)

		route := CaddyRoute{
			Match: []map[string]any{
				{
					"host": []string{d.Domain},
				},
			},
			Handle: []map[string]any{
				{
					"handler": "reverse_proxy",
					"upstreams": []map[string]any{
						{"dial": upstream},
					},
				},
			},
			Terminal: true,
		}
		routes = append(routes, route)
	}
	return routes
}

func (r *CaddyReconciler) getCaddyConfig(ctx context.Context) (map[string]any, error) {
	url := r.caddyAdmin + "/config/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("caddy admin returned %d", resp.StatusCode)
	}
	var config map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&config); err != nil {
		return nil, err
	}
	return config, nil
}

func (r *CaddyReconciler) extractRelevantRoutes(config map[string]any) []CaddyRoute {
	// Navigate to apps.http.servers.srv0.routes
	apps, ok := config["apps"].(map[string]any)
	if !ok {
		return nil
	}
	httpApp, ok := apps["http"].(map[string]any)
	if !ok {
		return nil
	}
	servers, ok := httpApp["servers"].(map[string]any)
	if !ok {
		return nil
	}
	srv0, ok := servers["srv0"].(map[string]any)
	if !ok {
		return nil
	}
	routesRaw, ok := srv0["routes"].([]any)
	if !ok {
		return nil
	}

	var routes []CaddyRoute
	for _, raw := range routesRaw {
		routeMap, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		// Check if this is one of our routes (has host matcher with our domains)
		if r.isOurRoute(routeMap) {
			var route CaddyRoute
			if match, ok := routeMap["match"].([]any); ok {
				for _, m := range match {
					if mm, ok := m.(map[string]any); ok {
						route.Match = append(route.Match, mm)
					}
				}
			}
			if handle, ok := routeMap["handle"].([]any); ok {
				for _, h := range handle {
					if hh, ok := h.(map[string]any); ok {
						route.Handle = append(route.Handle, hh)
					}
				}
			}
			if term, ok := routeMap["terminal"].(bool); ok {
				route.Terminal = term
			}
			routes = append(routes, route)
		}
	}
	return routes
}

func (r *CaddyReconciler) isOurRoute(route map[string]any) bool {
	match, ok := route["match"].([]any)
	if !ok {
		return false
	}
	for _, m := range match {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		var hosts []string
		switch raw := mm["host"].(type) {
		case []string:
			hosts = raw
		case []any:
			for _, h := range raw {
				if hs, ok := h.(string); ok {
					hosts = append(hosts, hs)
				}
			}
		}
		for _, hs := range hosts {
			// Check if this domain looks like ours (has a dot, not localhost)
			if strings.Contains(hs, ".") && !strings.HasSuffix(hs, ".local") {
				return true
			}
		}
	}
	return false
}

func (r *CaddyReconciler) routesEqual(desired, current []CaddyRoute) bool {
	if len(desired) != len(current) {
		return false
	}
	desiredHosts := make(map[string]bool)
	for _, route := range desired {
		for _, host := range routeHosts(route) {
			desiredHosts[host] = true
		}
	}
	currentHosts := make(map[string]bool)
	for _, route := range current {
		for _, host := range routeHosts(route) {
			currentHosts[host] = true
		}
	}
	if len(desiredHosts) != len(currentHosts) {
		return false
	}
	for host := range desiredHosts {
		if !currentHosts[host] {
			return false
		}
	}
	return true
}

// routeHosts extracts host matcher values from a route regardless of whether
// the host slice came from Go literals ([]string) or JSON decoding ([]any).
func routeHosts(route CaddyRoute) []string {
	var hosts []string
	for _, matcher := range route.Match {
		switch raw := matcher["host"].(type) {
		case []string:
			hosts = append(hosts, raw...)
		case []any:
			for _, h := range raw {
				if hs, ok := h.(string); ok {
					hosts = append(hosts, hs)
				}
			}
		}
	}
	return hosts
}

func (r *CaddyReconciler) mergeRoutes(currentConfig map[string]any, desired []CaddyRoute) map[string]any {
	// Deep copy the config
	config := deepCopy(currentConfig).(map[string]any)

	// Navigate to apps.http.servers.srv0.routes
	apps := config["apps"].(map[string]any)
	httpApp := apps["http"].(map[string]any)
	servers := httpApp["servers"].(map[string]any)
	srv0 := servers["srv0"].(map[string]any)

	// Get existing routes
	routesRaw, _ := srv0["routes"].([]any)

	// Filter out our old routes, keep others
	var filtered []any
	for _, raw := range routesRaw {
		if routeMap, ok := raw.(map[string]any); ok {
			if !r.isOurRoute(routeMap) {
				filtered = append(filtered, raw)
			}
		} else {
			filtered = append(filtered, raw)
		}
	}

	// Add our new routes
	for _, route := range desired {
		routeMap := map[string]any{
			"match":    route.Match,
			"handle":   route.Handle,
			"terminal": route.Terminal,
		}
		filtered = append(filtered, routeMap)
	}

	srv0["routes"] = filtered
	return config
}

func (r *CaddyReconciler) postCaddyConfig(ctx context.Context, config map[string]any) error {
	url := r.caddyAdmin + "/load"
	body, err := json.Marshal(config)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("caddy admin load returned %d", resp.StatusCode)
	}
	return nil
}

func (r *CaddyReconciler) computeFingerprints(routes []CaddyRoute) map[string]string {
	fp := make(map[string]string)
	for _, route := range routes {
		for _, m := range route.Match {
			if host, ok := m["host"].([]any); ok {
				for _, h := range host {
					if hs, ok := h.(string); ok {
						// Simple fingerprint
						data, _ := json.Marshal(route)
						fp[hs] = fmt.Sprintf("%x", len(data)) // Simplified
					}
				}
			}
		}
	}
	return fp
}

// deepCopy creates a deep copy of a map/array structure.
func deepCopy(v any) any {
	switch val := v.(type) {
	case map[string]any:
		copy := make(map[string]any, len(val))
		for k, v := range val {
			copy[k] = deepCopy(v)
		}
		return copy
	case []any:
		copy := make([]any, len(val))
		for i, v := range val {
			copy[i] = deepCopy(v)
		}
		return copy
	default:
		return val
	}
}

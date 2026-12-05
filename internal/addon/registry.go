package addon

import (
	"fmt"
	"sort"
	"sync"

	pkgaddon "moonwitness-control-plane/pkg/addon"
)

var (
	// DefaultRegistry is the package-level addon registry instance.
	DefaultRegistry = NewRegistry()
)

// Registry manages the collection of built-in and dynamic addons.
type Registry struct {
	mu     sync.RWMutex
	addons map[string]pkgaddon.Addon
}

// NewRegistry creates a new empty addon registry.
func NewRegistry() *Registry {
	return &Registry{
		addons: make(map[string]pkgaddon.Addon),
	}
}

// Register registers an addon into the registry. Returns an error if the addon is nil,
// has an empty ID, or an addon with the same ID is already registered.
func (r *Registry) Register(a pkgaddon.Addon) error {
	if a == nil {
		return fmt.Errorf("cannot register nil addon")
	}
	id := a.ID()
	if id == "" {
		return fmt.Errorf("addon ID cannot be empty")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.addons[id]; exists {
		return fmt.Errorf("addon with ID %q already registered", id)
	}
	r.addons[id] = a
	return nil
}

// RegisterBuiltin registers a compiled-in Go addon.
func (r *Registry) RegisterBuiltin(a pkgaddon.Addon) error {
	return r.Register(a)
}

// Get returns the registered addon with the specified ID, or false if not found.
func (r *Registry) Get(id string) (pkgaddon.Addon, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.addons[id]
	return a, ok
}

// List returns all registered addons sorted alphabetically by their ID.
func (r *Registry) List() []pkgaddon.Addon {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]pkgaddon.Addon, 0, len(r.addons))
	for _, a := range r.addons {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID() < out[j].ID()
	})
	return out
}

// Unregister removes an addon from the registry by ID. Returns true if removed.
func (r *Registry) Unregister(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.addons[id]; exists {
		delete(r.addons, id)
		return true
	}
	return false
}

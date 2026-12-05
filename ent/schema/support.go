package schema

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"reflect"
	"time"

	"moonwitness-control-plane/internal/auth"

	"entgo.io/ent"
	"entgo.io/ent/entql"
	"entgo.io/ent/privacy"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"entgo.io/ent/schema/mixin"
)

// newUUID generates a UUIDv4 string for Ent string IDs.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("generate uuid: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	s := hex.EncodeToString(b[:])
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

type queryRuleFunc func(context.Context, ent.Query) error

func (f queryRuleFunc) EvalQuery(ctx context.Context, q ent.Query) error {
	return f(ctx, q)
}

type entqlFilter interface {
	Where(entql.P)
}

func applyEntQLFilter(target any, p entql.P) error {
	m := reflect.ValueOf(target).MethodByName("Filter")
	if !m.IsValid() {
		return privacy.Denyf("ent/privacy: target %T does not support EntQL Filter()", target)
	}
	out := m.Call(nil)
	if len(out) != 1 {
		return privacy.Denyf("ent/privacy: unexpected Filter() signature on %T", target)
	}
	f, ok := out[0].Interface().(entqlFilter)
	if !ok {
		return privacy.Denyf("ent/privacy: filter on %T does not implement Where(entql.P)", target)
	}
	f.Where(p)
	return nil
}

func canMutateRole(role string) bool {
	switch role {
	case "owner", "admin", "writer", "service":
		return true
	default:
		return false
	}
}

// TimeMixin supplies canonical created/updated timestamp fields.
type TimeMixin struct{ mixin.Schema }

func (TimeMixin) Fields() []ent.Field {
	return []ent.Field{
		field.Time("created_at").Default(time.Now).Immutable(),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
	}
}

// TenantMixin adds tenant_id, a tenant index, and deny-overrides-allow privacy isolation to tenant-scoped entities.
type TenantMixin struct{ mixin.Schema }

func (TenantMixin) Fields() []ent.Field {
	return []ent.Field{field.String("tenant_id").NotEmpty()}
}

func (TenantMixin) Indexes() []ent.Index {
	return []ent.Index{index.Fields("tenant_id")}
}

func (TenantMixin) Policy() ent.Policy {
	return privacy.Policy{
		Query: privacy.QueryPolicy{
			queryRuleFunc(func(ctx context.Context, q ent.Query) error {
				v, ok := auth.ViewerFromContext(ctx)
				if !ok {
					return privacy.Denyf("ent/privacy: missing auth viewer in context")
				}
				if v.IsSystem {
					return privacy.Allow
				}
				if v.TenantID == "" {
					return privacy.Denyf("ent/privacy: viewer missing tenant_id")
				}
				if err := applyEntQLFilter(q, entql.FieldEQ("tenant_id", v.TenantID)); err != nil {
					return err
				}
				return privacy.Allow
			}),
		},
		Mutation: privacy.MutationPolicy{
			privacy.MutationRuleFunc(func(ctx context.Context, m ent.Mutation) error {
				v, ok := auth.ViewerFromContext(ctx)
				if !ok {
					return privacy.Denyf("ent/privacy: missing auth viewer in context")
				}
				if v.IsSystem {
					return privacy.Allow
				}
				if v.TenantID == "" {
					return privacy.Denyf("ent/privacy: viewer missing tenant_id")
				}
				if !canMutateRole(v.Role) {
					return privacy.Denyf("ent/privacy: role %q cannot mutate tenant resources", v.Role)
				}
				if m.Op().Is(ent.OpCreate) {
					raw, exists := m.Field("tenant_id")
					tid, _ := raw.(string)
					if !exists || tid == "" || tid != v.TenantID {
						return privacy.Denyf("ent/privacy: cross-tenant create denied (viewer=%q, target=%q)", v.TenantID, tid)
					}
					return privacy.Allow
				}
				if raw, exists := m.Field("tenant_id"); exists {
					if tid, _ := raw.(string); tid != v.TenantID {
						return privacy.Denyf("ent/privacy: cross-tenant mutation denied (viewer=%q, target=%q)", v.TenantID, tid)
					}
				}
				if err := applyEntQLFilter(m, entql.FieldEQ("tenant_id", v.TenantID)); err != nil {
					return err
				}
				return privacy.Allow
			}),
		},
	}
}

// AppendOnlyMixin rejects update and delete mutations via both privacy policy and runtime hook.
type AppendOnlyMixin struct{ mixin.Schema }

func (AppendOnlyMixin) Policy() ent.Policy {
	return privacy.Policy{
		Mutation: privacy.MutationPolicy{
			privacy.DenyMutationOperationRule(ent.OpUpdate | ent.OpUpdateOne | ent.OpDelete | ent.OpDeleteOne),
		},
	}
}

func (AppendOnlyMixin) Hooks() []ent.Hook {
	return []ent.Hook{func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, m ent.Mutation) (ent.Value, error) {
			if m.Op().Is(ent.OpUpdate | ent.OpUpdateOne | ent.OpDelete | ent.OpDeleteOne) {
				return nil, fmt.Errorf("append-only entity %q cannot be updated or deleted", m.Type())
			}
			return next.Mutate(ctx, m)
		})
	}}
}

// TenantEntityPolicy enforces tenant self-visibility (and child agency visibility) on the Tenant entity.
func TenantEntityPolicy() ent.Policy {
	return privacy.Policy{
		Query: privacy.QueryPolicy{
			queryRuleFunc(func(ctx context.Context, q ent.Query) error {
				v, ok := auth.ViewerFromContext(ctx)
				if !ok {
					return privacy.Denyf("ent/privacy: missing auth viewer in context")
				}
				if v.IsSystem {
					return privacy.Allow
				}
				if v.TenantID == "" {
					return privacy.Denyf("ent/privacy: viewer missing tenant_id")
				}
				if err := applyEntQLFilter(q, entql.Or(
					entql.FieldEQ("id", v.TenantID),
					entql.FieldEQ("parent_tenant_id", v.TenantID),
				)); err != nil {
					return err
				}
				return privacy.Allow
			}),
		},
		Mutation: privacy.MutationPolicy{
			privacy.MutationRuleFunc(func(ctx context.Context, m ent.Mutation) error {
				v, ok := auth.ViewerFromContext(ctx)
				if !ok {
					return privacy.Denyf("ent/privacy: missing auth viewer in context")
				}
				if v.IsSystem {
					return privacy.Allow
				}
				if m.Op().Is(ent.OpCreate | ent.OpDelete | ent.OpDeleteOne) {
					return privacy.Denyf("ent/privacy: tenant creation or deletion requires system viewer")
				}
				if v.TenantID == "" || !canMutateRole(v.Role) {
					return privacy.Denyf("ent/privacy: insufficient permissions to update tenant")
				}
				if err := applyEntQLFilter(m, entql.FieldEQ("id", v.TenantID)); err != nil {
					return err
				}
				return privacy.Allow
			}),
		},
	}
}

// PlanCatalogPolicy allows authenticated viewers to read commercial plans and restricts mutations to system viewers.
func PlanCatalogPolicy() ent.Policy {
	return privacy.Policy{
		Query: privacy.QueryPolicy{
			privacy.ContextQueryMutationRule(func(ctx context.Context) error {
				v, ok := auth.ViewerFromContext(ctx)
				if !ok {
					return privacy.Denyf("ent/privacy: missing auth viewer in context")
				}
				if v.IsSystem || v.TenantID != "" || v.Subject != "" {
					return privacy.Allow
				}
				return privacy.Denyf("ent/privacy: unauthenticated plan query")
			}),
		},
		Mutation: privacy.MutationPolicy{
			privacy.ContextQueryMutationRule(func(ctx context.Context) error {
				v, ok := auth.ViewerFromContext(ctx)
				if !ok {
					return privacy.Denyf("ent/privacy: missing auth viewer in context")
				}
				if v.IsSystem {
					return privacy.Allow
				}
				return privacy.Denyf("ent/privacy: plan catalog mutation requires system viewer")
			}),
		},
	}
}

// SystemOnlyPolicy restricts access to system viewers (and AccessSetup for first-bootstrap setup tokens).
func SystemOnlyPolicy() ent.Policy {
	return privacy.Policy{
		Query: privacy.QueryPolicy{
			privacy.ContextQueryMutationRule(func(ctx context.Context) error {
				v, ok := auth.ViewerFromContext(ctx)
				if !ok {
					return privacy.Denyf("ent/privacy: missing auth viewer in context")
				}
				if v.IsSystem || v.AuthClass == auth.AccessSetup {
					return privacy.Allow
				}
				return privacy.Denyf("ent/privacy: system viewer required")
			}),
		},
		Mutation: privacy.MutationPolicy{
			privacy.ContextQueryMutationRule(func(ctx context.Context) error {
				v, ok := auth.ViewerFromContext(ctx)
				if !ok {
					return privacy.Denyf("ent/privacy: missing auth viewer in context")
				}
				if v.IsSystem || v.AuthClass == auth.AccessSetup {
					return privacy.Allow
				}
				return privacy.Denyf("ent/privacy: system viewer required")
			}),
		},
	}
}

package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// Entitlement holds plan-gated per-tenant limits and feature flags.
type Entitlement struct{ ent.Schema }

func (Entitlement) Mixin() []ent.Mixin { return []ent.Mixin{TenantMixin{}, TimeMixin{}} }

func (Entitlement) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("subscription_id").Optional().Nillable(),
		field.String("plan_id").Optional().Nillable(),
		field.String("key").NotEmpty(),
		field.Int64("value_int").Optional().Nillable(),
		field.Bool("value_bool").Optional().Nillable(),
		field.JSON("value_json", map[string]any{}).Optional(),
		field.Enum("state").Values("active", "disabled", "overridden").Default("active"),
	}
}

func (Entitlement) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("tenant", Tenant.Type).Ref("entitlements").Unique().Field("tenant_id").Required(),
		edge.From("subscription", Subscription.Type).Ref("entitlements").Unique().Field("subscription_id"),
		edge.From("plan", Plan.Type).Ref("entitlements").Unique().Field("plan_id"),
	}
}

func (Entitlement) Indexes() []ent.Index {
	return []ent.Index{index.Fields("tenant_id", "key").Unique()}
}

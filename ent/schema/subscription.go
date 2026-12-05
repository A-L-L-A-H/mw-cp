package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// Subscription holds the recurring billing state machine.
type Subscription struct{ ent.Schema }

func (Subscription) Mixin() []ent.Mixin { return []ent.Mixin{TenantMixin{}, TimeMixin{}} }

func (Subscription) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("plan_id").NotEmpty(),
		field.Enum("status").Values("trialing", "active", "past_due", "suspended", "cancelled").Default("trialing"),
		field.String("provider").Optional().Default(""),
		field.String("provider_subscription_id").Optional().Nillable(),
		field.Time("trial_ends_at").Optional().Nillable(),
		field.Time("current_period_start").Optional().Nillable(),
		field.Time("current_period_end").Optional().Nillable(),
		field.Time("cancel_at").Optional().Nillable(),
		field.Time("canceled_at").Optional().Nillable(),
		field.JSON("billing_json", map[string]any{}).Optional(),
	}
}

func (Subscription) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("tenant", Tenant.Type).Ref("subscriptions").Unique().Field("tenant_id").Required(),
		edge.From("plan", Plan.Type).Ref("subscriptions").Unique().Field("plan_id").Required(),
		edge.To("entitlements", Entitlement.Type),
		edge.To("invoices", Invoice.Type),
	}
}

func (Subscription) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "plan_id"),
		index.Fields("provider_subscription_id").Unique(),
	}
}

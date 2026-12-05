package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// Tenant holds an agency/tenant hierarchy and commercial plan tier.
type Tenant struct{ ent.Schema }

func (Tenant) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (Tenant) Policy() ent.Policy { return TenantEntityPolicy() }

func (Tenant) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("name").NotEmpty(),
		field.String("slug").NotEmpty().Unique(),
		field.Enum("plan_tier").Values("free", "starter", "pro", "business", "enterprise", "agency").Default("free"),
		field.Enum("status").Values("pending", "active", "suspended", "cancelled").Default("pending"),
		field.String("parent_tenant_id").Optional().Nillable(),
	}
}

func (Tenant) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("children", Tenant.Type).From("parent").Unique().Field("parent_tenant_id"),
		edge.To("users", User.Type),
		edge.To("apps", App.Type),
		edge.To("deployments", Deployment.Type),
		edge.To("subscriptions", Subscription.Type),
		edge.To("entitlements", Entitlement.Type),
		edge.To("custom_domains", CustomDomain.Type),
		edge.To("addon_installs", AddonInstall.Type),
		edge.To("invoices", Invoice.Type),
		edge.To("usage_events", UsageEvent.Type),
		edge.To("evidence_events", EvidenceEvent.Type),
	}
}

func (Tenant) Indexes() []ent.Index { return []ent.Index{index.Fields("parent_tenant_id")} }

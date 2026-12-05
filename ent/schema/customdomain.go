package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// CustomDomain holds ownership and verification history for app domains.
type CustomDomain struct{ ent.Schema }

func (CustomDomain) Mixin() []ent.Mixin { return []ent.Mixin{TenantMixin{}, TimeMixin{}} }

func (CustomDomain) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("app_id").NotEmpty(),
		field.String("domain").NotEmpty().Unique(),
		field.Enum("status").Values("pending", "verifying", "verified", "failed", "expired").Default("pending"),
		field.Enum("verification_method").Values("dns", "http", "email").Default("dns"),
		field.String("verification_token").Sensitive().Optional().Default(""),
		field.JSON("verification_history", []map[string]any{}).Optional(),
		field.Time("verified_at").Optional().Nillable(),
		field.Time("expires_at").Optional().Nillable(),
	}
}

func (CustomDomain) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("tenant", Tenant.Type).Ref("custom_domains").Unique().Field("tenant_id").Required(),
		edge.From("app", App.Type).Ref("custom_domains").Unique().Field("app_id").Required(),
	}
}

func (CustomDomain) Indexes() []ent.Index { return []ent.Index{index.Fields("tenant_id", "app_id")} }

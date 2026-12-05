package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"time"
)

// UsageEvent is a tenant-attributed append-only metering record.
type UsageEvent struct{ ent.Schema }

func (UsageEvent) Mixin() []ent.Mixin {
	return []ent.Mixin{AppendOnlyMixin{}, TenantMixin{}, TimeMixin{}}
}

func (UsageEvent) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("app_id").Optional().Nillable(),
		field.String("dimension").NotEmpty(),
		field.Int64("quantity").Default(0),
		field.String("unit").Optional().Default(""),
		field.String("correlation_id").NotEmpty(),
		field.JSON("payload", map[string]any{}).Optional(),
		field.Time("occurred_at").Default(time.Now).Immutable(),
	}
}

func (UsageEvent) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("tenant", Tenant.Type).Ref("usage_events").Unique().Field("tenant_id").Required(),
		edge.From("app", App.Type).Ref("usage_events").Unique().Field("app_id"),
	}
}

func (UsageEvent) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "correlation_id"),
		index.Fields("tenant_id", "dimension", "occurred_at"),
	}
}

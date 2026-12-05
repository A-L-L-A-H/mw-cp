package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"time"
)

// EvidenceEvent is an append-only MoonWitness audit/evidence record.
type EvidenceEvent struct{ ent.Schema }

func (EvidenceEvent) Mixin() []ent.Mixin {
	return []ent.Mixin{AppendOnlyMixin{}, TenantMixin{}, TimeMixin{}}
}

func (EvidenceEvent) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("app_id").Optional().Nillable(),
		field.String("actor_subject").Optional().Default(""),
		field.String("action").NotEmpty(),
		field.String("resource_type").Optional().Default(""),
		field.String("resource_id").Optional().Default(""),
		field.String("correlation_id").NotEmpty(),
		field.String("build_manifest_hash").Optional().Default(""),
		field.JSON("config_diff", map[string]any{}).Optional(),
		field.JSON("payload", map[string]any{}).Optional(),
		field.String("signature").Optional().Default(""),
		field.Time("occurred_at").Default(time.Now).Immutable(),
	}
}

func (EvidenceEvent) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("tenant", Tenant.Type).Ref("evidence_events").Unique().Field("tenant_id").Required(),
		edge.From("app", App.Type).Ref("evidence_events").Unique().Field("app_id"),
	}
}

func (EvidenceEvent) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "correlation_id"),
		index.Fields("tenant_id", "action", "occurred_at"),
	}
}

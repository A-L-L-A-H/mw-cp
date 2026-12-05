package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// App holds PaaS application configuration and autosleep policy.
type App struct{ ent.Schema }

func (App) Mixin() []ent.Mixin { return []ent.Mixin{TenantMixin{}, TimeMixin{}} }

func (App) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("slug").NotEmpty(),
		field.String("name").NotEmpty(),
		field.String("image").Optional().Default(""),
		field.Int("port").Default(80),
		field.String("domain").Optional().Default(""),
		field.JSON("env_json", map[string]string{}).Optional(),
		field.Text("compose_spec").Optional().Default(""),
		field.String("git_repo").Optional().Default(""),
		field.String("container_name").Optional().Default(""),
		field.String("container_id").Optional().Default(""),
		field.String("status").Default("deploying"),
		field.JSON("volumes_json", []string{}).Optional(),
		field.String("memory_limit").Optional().Default(""),
		field.String("cpu_limit").Optional().Default(""),
		field.Bool("autosleep_enabled").Default(false),
		field.Int("idle_timeout_seconds").Default(900),
		field.Int("min_instances").Default(0),
		field.Time("last_active_at").Optional().Nillable(),
		field.String("wake_url").Optional().Default(""),
	}
}

func (App) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("tenant", Tenant.Type).Ref("apps").Unique().Field("tenant_id").Required(),
		edge.To("deployments", Deployment.Type),
		edge.To("custom_domains", CustomDomain.Type),
		edge.To("usage_events", UsageEvent.Type),
		edge.To("evidence_events", EvidenceEvent.Type),
	}
}

func (App) Indexes() []ent.Index { return []ent.Index{index.Fields("tenant_id", "slug").Unique()} }

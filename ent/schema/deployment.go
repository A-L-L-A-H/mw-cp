package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// Deployment holds an auditable application deployment event.
type Deployment struct{ ent.Schema }

// Annotations maps Ent's Deployment entity onto the pre-existing app deployment
// table. The legacy `deployments` table is owned by /api/deployments and has a
// different service-level shape, so it must not be reused here.
func (Deployment) Annotations() []schema.Annotation {
	return []schema.Annotation{
		entsql.Annotation{Table: "app_deployments"},
	}
}

func (Deployment) Mixin() []ent.Mixin { return []ent.Mixin{TenantMixin{}, TimeMixin{}} }

func (Deployment) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("app_id").NotEmpty(),
		field.String("action").NotEmpty(),
		field.String("image").Optional().Default(""),
		field.String("status").Default("pending"),
		field.Text("message").Optional().Default(""),
	}
}

func (Deployment) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("tenant", Tenant.Type).Ref("deployments").Unique().Field("tenant_id").Required(),
		edge.From("app", App.Type).Ref("deployments").Unique().Field("app_id").Required(),
	}
}

func (Deployment) Indexes() []ent.Index {
	return []ent.Index{index.Fields("tenant_id", "app_id"), index.Fields("created_at")}
}

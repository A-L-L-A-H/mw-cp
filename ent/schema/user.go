package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// User holds a mw-rid identity or local break-glass identity.
type User struct{ ent.Schema }

func (User) Mixin() []ent.Mixin { return []ent.Mixin{TenantMixin{}, TimeMixin{}} }

func (User) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("subject").NotEmpty().Unique(),
		field.String("email").NotEmpty().Unique(),
		field.String("name").Optional().Default(""),
		field.Enum("role").Values("owner", "admin", "writer", "reader", "service").Default("reader"),
		field.String("password_hash").Optional().Sensitive(),
		field.String("salt").Optional().Sensitive(),
	}
}

func (User) Edges() []ent.Edge {
	return []ent.Edge{edge.From("tenant", Tenant.Type).Ref("users").Unique().Field("tenant_id").Required()}
}

func (User) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "subject").Unique(),
		index.Fields("tenant_id", "email"),
	}
}

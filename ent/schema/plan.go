package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
)

// Plan holds a versioned commercial plan/SKU catalog.
type Plan struct{ ent.Schema }

func (Plan) Mixin() []ent.Mixin { return []ent.Mixin{TimeMixin{}} }

func (Plan) Policy() ent.Policy { return PlanCatalogPolicy() }

func (Plan) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("slug").NotEmpty().Unique(),
		field.String("name").NotEmpty(),
		field.Enum("tier").Values("free", "starter", "pro", "business", "enterprise", "agency").Default("free"),
		field.String("description").Optional().Default(""),
		field.Enum("status").Values("draft", "active", "archived").Default("draft"),
		field.Int64("price_cents").Default(0),
		field.String("currency").Default("USD"),
		field.Enum("billing_interval").Values("monthly", "yearly", "usage").Default("monthly"),
		field.JSON("pricing_json", map[string]any{}).Optional(),
		field.Bool("tax_inclusive").Default(false),
	}
}

func (Plan) Edges() []ent.Edge {
	return []ent.Edge{edge.To("subscriptions", Subscription.Type), edge.To("entitlements", Entitlement.Type)}
}

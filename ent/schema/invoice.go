package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// Invoice holds billing documents and provider webhook state.
type Invoice struct{ ent.Schema }

func (Invoice) Mixin() []ent.Mixin { return []ent.Mixin{TenantMixin{}, TimeMixin{}} }

func (Invoice) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("subscription_id").Optional().Nillable(),
		field.String("number").NotEmpty().Unique(),
		field.String("currency").Default("USD"),
		field.Int64("amount_cents").Default(0),
		field.Int64("tax_cents").Default(0),
		field.Enum("status").Values("draft", "open", "paid", "void", "uncollectible").Default("draft"),
		field.String("provider").Optional().Default(""),
		field.String("provider_invoice_id").Optional().Nillable(),
		field.Time("period_start").Optional().Nillable(),
		field.Time("period_end").Optional().Nillable(),
		field.Time("due_at").Optional().Nillable(),
		field.Time("paid_at").Optional().Nillable(),
	}
}

func (Invoice) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("tenant", Tenant.Type).Ref("invoices").Unique().Field("tenant_id").Required(),
		edge.From("subscription", Subscription.Type).Ref("invoices").Unique().Field("subscription_id"),
	}
}

func (Invoice) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("tenant_id", "status"),
		index.Fields("provider_invoice_id").Unique(),
	}
}

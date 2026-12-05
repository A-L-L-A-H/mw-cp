package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"time"
)

// SetupToken holds only the SHA-256 hash of a first-bootstrap token.
type SetupToken struct{ ent.Schema }

func (SetupToken) Policy() ent.Policy { return SystemOnlyPolicy() }

func (SetupToken) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("token_hash").NotEmpty().Unique().Sensitive(),
		field.Time("expires_at"),
		field.Time("used_at").Optional().Nillable(),
		field.Time("created_at").Default(time.Now).Immutable(),
	}
}

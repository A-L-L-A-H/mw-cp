package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// AddonInstall holds addon lifecycle state and marketplace metadata.
type AddonInstall struct{ ent.Schema }

func (AddonInstall) Mixin() []ent.Mixin { return []ent.Mixin{TenantMixin{}, TimeMixin{}} }

func (AddonInstall) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable().DefaultFunc(newUUID),
		field.String("addon_id").NotEmpty(),
		field.String("slug").NotEmpty(),
		field.String("name").Optional().Default(""),
		field.String("version").Optional().Default(""),
		field.Enum("status").Values("validating", "installing", "installed", "upgrading", "rollback", "failed", "uninstalled").Default("validating"),
		field.String("manifest_hash").Optional().Default(""),
		field.String("signature").Optional().Default(""),
		field.Int("revenue_share_bps").Default(0),
		field.JSON("config_json", map[string]any{}).Optional(),
	}
}

func (AddonInstall) Edges() []ent.Edge {
	return []ent.Edge{edge.From("tenant", Tenant.Type).Ref("addon_installs").Unique().Field("tenant_id").Required()}
}

func (AddonInstall) Indexes() []ent.Index {
	return []ent.Index{index.Fields("tenant_id", "addon_id", "version").Unique()}
}

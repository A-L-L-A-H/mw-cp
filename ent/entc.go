//go:build ignore

package main

import (
	"log"

	"entgo.io/ent"
	"entgo.io/ent/entc/gen"
	"entgo.io/ent/entc/load"

	"moonwitness-control-plane/ent/schema"
)

func main() {
	rawSchemas := []ent.Interface{
		schema.AddonInstall{},
		schema.App{},
		schema.CustomDomain{},
		schema.Deployment{},
		schema.Entitlement{},
		schema.EvidenceEvent{},
		schema.Invoice{},
		schema.Plan{},
		schema.SetupToken{},
		schema.Subscription{},
		schema.Tenant{},
		schema.UsageEvent{},
		schema.User{},
	}
	schemas := make([]*load.Schema, 0, len(rawSchemas))
	for _, s := range rawSchemas {
		b, err := load.MarshalSchema(s)
		if err != nil {
			log.Fatalf("marshal schema: %v", err)
		}
		ls, err := load.UnmarshalSchema(b)
		if err != nil {
			log.Fatalf("unmarshal schema: %v", err)
		}
		schemas = append(schemas, ls)
	}
	storage, err := gen.NewStorage("sql")
	if err != nil {
		log.Fatalf("new storage: %v", err)
	}
	cfg := &gen.Config{
		Schema:  "moonwitness-control-plane/ent/schema",
		Package: "moonwitness-control-plane/ent",
		Target:  ".",
		Storage: storage,
		Features: []gen.Feature{
			gen.FeaturePrivacy,
			gen.FeatureEntQL,
		},
	}
	graph, err := gen.NewGraph(cfg, schemas...)
	if err != nil {
		log.Fatalf("new graph: %v", err)
	}
	if err := graph.Gen(); err != nil {
		log.Fatalf("generate: %v", err)
	}
}

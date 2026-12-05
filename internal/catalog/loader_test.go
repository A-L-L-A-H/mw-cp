package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleManifest = `app_id: "sample-app"
display_name: "Sample App"
description: "Sample manifest used by loader tests."
icon: "box"
category: "devtools"
env_schema:
  - key: "APP_TOKEN"
    label: "App token"
    description: "Token consumed by the app."
    default: ""
    required: true
    secret: true
ports:
  - 8080
volumes:
  - "/data"
healthcheck:
  service: "sample-app"
  command: "wget -q -O /dev/null http://127.0.0.1:8080/"
  path: "/"
  port: 8080
`

func TestCatalogLoader(t *testing.T) {
	manifest, err := Parse(sampleManifest)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if manifest.AppID != "sample-app" || manifest.DisplayName != "Sample App" {
		t.Fatalf("bad identity: %+v", manifest)
	}
	if len(manifest.EnvSchema) != 1 || manifest.EnvSchema[0].Key != "APP_TOKEN" {
		t.Fatalf("bad env schema: %+v", manifest.EnvSchema)
	}
	if !manifest.EnvSchema[0].Required || !manifest.EnvSchema[0].Secret {
		t.Fatalf("bad env flags: %+v", manifest.EnvSchema[0])
	}
	if len(manifest.Ports) != 1 || manifest.Ports[0] != 8080 {
		t.Fatalf("bad ports: %+v", manifest.Ports)
	}
	if len(manifest.Volumes) != 1 || manifest.Volumes[0] != "/data" {
		t.Fatalf("bad volumes: %+v", manifest.Volumes)
	}
	if manifest.Healthcheck.Port != 8080 || manifest.Healthcheck.Service != "sample-app" {
		t.Fatalf("bad healthcheck: %+v", manifest.Healthcheck)
	}
}

func TestCatalogLoader_Validation(t *testing.T) {
	cases := map[string]string{
		"missing app_id":      strings.Replace(sampleManifest, `app_id: "sample-app"`, `app_id: ""`, 1),
		"uppercase app_id":    strings.Replace(sampleManifest, `app_id: "sample-app"`, `app_id: "Sample-App"`, 1),
		"missing display":     strings.Replace(sampleManifest, `display_name: "Sample App"`, `display_name: ""`, 1),
		"missing description": strings.Replace(sampleManifest, `description: "Sample manifest used by loader tests."`, `description: ""`, 1),
		"missing icon":        strings.Replace(sampleManifest, `icon: "box"`, `icon: ""`, 1),
		"bad category":        strings.Replace(sampleManifest, `category: "devtools"`, `category: "unknown"`, 1),
		"missing port":        strings.Replace(sampleManifest, "ports:\n  - 8080", "ports: []", 1),
		"bad port":            strings.Replace(sampleManifest, "  - 8080", "  - 70000", 1),
		"missing health svc":  strings.Replace(sampleManifest, `service: "sample-app"`, `service: ""`, 1),
		"unknown field":       sampleManifest + "extra: \"value\"\n",
		"duplicate env key":   strings.Replace(sampleManifest, `  - key: "APP_TOKEN"`, "  - key: \"APP_TOKEN\"\n  - key: \"APP_TOKEN\"", 1),
	}
	for name, source := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(source); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestCatalogLoader_Escaping(t *testing.T) {
	source := strings.Replace(sampleManifest, `description: "Sample manifest used by loader tests."`, `description: "line one\nline two and \"quote\""`, 1)
	manifest, err := Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(manifest.Description, "line two") || !strings.Contains(manifest.Description, `"quote"`) {
		t.Fatalf("bad unquoting: %q", manifest.Description)
	}
}

func TestCatalogLoader_LoadDir(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "alpha.yaml")
	second := filepath.Join(dir, "beta.yaml")
	if err := os.WriteFile(first, []byte(strings.Replace(sampleManifest, "sample-app", "alpha-app", -1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte(strings.Replace(sampleManifest, "sample-app", "beta-app", -1)), 0o600); err != nil {
		t.Fatal(err)
	}
	manifests, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifests) != 2 || manifests[0].AppID != "alpha-app" || manifests[1].AppID != "beta-app" {
		t.Fatalf("bad load dir result: %+v", manifests)
	}
}

func TestCatalogLoader_Corpus(t *testing.T) {
	dir := filepath.Join("..", "..", "catalog", "manifests")
	manifests, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir(%s): %v", dir, err)
	}
	if len(manifests) < 570 {
		t.Fatalf("manifest count = %d, want >= 570", len(manifests))
	}
	categories := map[string]bool{}
	for _, manifest := range manifests {
		categories[manifest.Category] = true
	}
	for _, category := range Categories {
		if !categories[category] {
			t.Errorf("category %q missing", category)
		}
	}
}

package buildpack

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuildpackDetect(t *testing.T) {
	tests := []struct {
		name         string
		fixtureDir   string
		wantRuntime  string
		wantPort     int
		wantBuildCmd string
		wantStartCmd string
		files        map[string]string
	}{
		{
			name:         "nextjs",
			fixtureDir:   "nextjs",
			wantRuntime:  "nextjs",
			wantPort:     3000,
			wantBuildCmd: "npm ci && npm run build",
			wantStartCmd: "npm start",
			files: map[string]string{
				"package.json":   `{"name": "test", "dependencies": {"next": "14.0.0"}}`,
				"next.config.js": `module.exports = {}`,
			},
		},
		{
			name:         "nodejs",
			fixtureDir:   "nodejs",
			wantRuntime:  "nodejs",
			wantPort:     3000,
			wantBuildCmd: "npm ci --omit=dev",
			wantStartCmd: "node index.js",
			files: map[string]string{
				"package.json": `{"name": "test", "main": "index.js"}`,
				"index.js":     `console.log("hello")`,
			},
		},
		{
			name:         "go",
			fixtureDir:   "go",
			wantRuntime:  "go",
			wantPort:     8080,
			wantBuildCmd: "CGO_ENABLED=0 go build -o server .",
			wantStartCmd: "./server",
			files: map[string]string{
				"go.mod": `module test

go 1.24`,
				"main.go": `package main

func main() {}`,
			},
		},
		{
			name:         "rust",
			fixtureDir:   "rust",
			wantRuntime:  "rust",
			wantPort:     8080,
			wantBuildCmd: "cargo build --release",
			wantStartCmd: "./target/release/app",
			files: map[string]string{
				"Cargo.toml": `[package]
name = "test"
version = "0.1.0"

[dependencies]`,
				"src/main.rs": `fn main() {}`,
			},
		},
		{
			name:         "python",
			fixtureDir:   "python",
			wantRuntime:  "python",
			wantPort:     8000,
			wantBuildCmd: "pip install --no-cache-dir -r requirements.txt",
			wantStartCmd: "python main.py",
			files: map[string]string{
				"requirements.txt": "fastapi==0.100.0\nuvicorn==0.23.0",
				"main.py": `from fastapi import FastAPI
app = FastAPI()`,
			},
		},
		{
			name:         "php",
			fixtureDir:   "php",
			wantRuntime:  "php",
			wantPort:     8080,
			wantBuildCmd: "composer install --no-dev --optimize-autoloader",
			wantStartCmd: "php -S 0.0.0.0:8080 -t /app",
			files: map[string]string{
				"composer.json": `{"require": {"php": "^8.3"}}`,
				"index.php":     `<?php echo "hello";`,
			},
		},
		{
			name:         "ruby",
			fixtureDir:   "ruby",
			wantRuntime:  "ruby",
			wantPort:     8080,
			wantBuildCmd: "bundle install --without development test",
			wantStartCmd: "bundle exec rackup -p 8080",
			files: map[string]string{
				"Gemfile": `source "https://rubygems.org"
gem "rack"`,
				"config.ru": `require "rack"
run ->(env) { [200, {}, ["hello"]] }`,
			},
		},
		{
			name:         "java",
			fixtureDir:   "java",
			wantRuntime:  "java",
			wantPort:     8080,
			wantBuildCmd: "./mvnw -q package -DskipTests",
			wantStartCmd: "java -jar app.jar",
			files: map[string]string{
				"pom.xml": `<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>test</artifactId><version>1.0</version></project>`,
				"mvnw": `#!/bin/sh
exec maven "$@"`,
			},
		},
		{
			name:         "dotnet",
			fixtureDir:   "dotnet",
			wantRuntime:  "dotnet",
			wantPort:     8080,
			wantBuildCmd: "dotnet publish -c Release -o /app",
			wantStartCmd: "dotnet app.dll",
			files: map[string]string{
				"global.json": `{"sdk": {"version": "8.0.0"}}`,
				"app.csproj":  `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`,
			},
		},
		{
			name:         "static",
			fixtureDir:   "static",
			wantRuntime:  "static",
			wantPort:     80,
			wantBuildCmd: "",
			wantStartCmd: "nginx -g 'daemon off;'",
			files: map[string]string{
				"index.html": `<html><body>Hello</body></html>`,
			},
		},
		{
			name:         "dotnet csproj fallback",
			fixtureDir:   "dotnet-csproj",
			wantRuntime:  "dotnet",
			wantPort:     8080,
			wantBuildCmd: "dotnet publish -c Release -o /app",
			wantStartCmd: "dotnet app.dll",
			files: map[string]string{
				"app.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`,
			},
		},
		{
			name:         "port override via PORT file",
			fixtureDir:   "port-override",
			wantRuntime:  "nodejs",
			wantPort:     4000,
			wantBuildCmd: "npm ci --omit=dev",
			wantStartCmd: "node index.js",
			files: map[string]string{
				"package.json": `{"name": "test", "main": "index.js"}`,
				"index.js":     `console.log("hello")`,
				"PORT":         "PORT=4000",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := setupTestFixture(t, tt.fixtureDir, tt.files)
			result := Detect(dir)
			if result.Runtime != tt.wantRuntime {
				t.Errorf("Detect(%q) runtime = %q, want %q", dir, result.Runtime, tt.wantRuntime)
			}
			if result.Port != tt.wantPort {
				t.Errorf("Detect(%q) port = %d, want %d", dir, result.Port, tt.wantPort)
			}
			if result.BuildCommand != tt.wantBuildCmd {
				t.Errorf("Detect(%q) build command = %q, want %q", dir, result.BuildCommand, tt.wantBuildCmd)
			}
			if result.StartCommand != tt.wantStartCmd {
				t.Errorf("Detect(%q) start command = %q, want %q", dir, result.StartCommand, tt.wantStartCmd)
			}
			if result.Dockerfile == "" {
				t.Errorf("Detect(%q) dockerfile should not be empty", dir)
			}
		})
	}
}

func TestBuildpackDetect_NoMatch(t *testing.T) {
	dir := "testdata/nomatch"
	result := Detect(dir)
	if result.Runtime != "" {
		t.Errorf("Detect(%q) runtime = %q, want empty", dir, result.Runtime)
	}
}

func TestBuildpackDetect_NextJSWithoutConfig(t *testing.T) {
	dir := "testdata/nextjs-no-config"
	result := Detect(dir)
	if result.Runtime != "nodejs" {
		t.Errorf("Detect(%q) runtime = %q, want nodejs (no next.config)", dir, result.Runtime)
	}
}

func TestBuildpackRuntimes(t *testing.T) {
	runtimes := Runtimes()
	expected := []string{"dotnet", "go", "java", "nextjs", "nodejs", "php", "python", "ruby", "rust", "static"}
	if len(runtimes) != len(expected) {
		t.Errorf("Runtimes() = %v, want %v", runtimes, expected)
	}
	for i, r := range runtimes {
		if r != expected[i] {
			t.Errorf("Runtimes()[%d] = %q, want %q", i, r, expected[i])
		}
	}
}

func setupTestFixture(t *testing.T, name string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join("testdata", name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	for fname, content := range files {
		path := filepath.Join(dir, fname)
		// Ensure parent directory exists for nested files like src/main.rs
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatalf("mkdir parent of %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	return dir
}

func TestBuildpackDetect_Fixtures(t *testing.T) {
	t.Run("nodejs", func(t *testing.T) {
		setupTestFixture(t, "nodejs", map[string]string{
			"package.json": `{"name": "test", "main": "index.js"}`,
			"index.js":     `console.log("hello")`,
		})
		result := Detect("testdata/nodejs")
		if result.Runtime != "nodejs" {
			t.Errorf("runtime = %q, want nodejs", result.Runtime)
		}
	})

	t.Run("nextjs", func(t *testing.T) {
		setupTestFixture(t, "nextjs", map[string]string{
			"package.json":   `{"name": "test", "dependencies": {"next": "14.0.0"}}`,
			"next.config.js": `module.exports = {}`,
		})
		result := Detect("testdata/nextjs")
		if result.Runtime != "nextjs" {
			t.Errorf("runtime = %q, want nextjs", result.Runtime)
		}
	})

	t.Run("nextjs-no-config", func(t *testing.T) {
		setupTestFixture(t, "nextjs-no-config", map[string]string{
			"package.json": `{"name": "test", "dependencies": {"next": "14.0.0"}}`,
		})
		result := Detect("testdata/nextjs-no-config")
		if result.Runtime != "nodejs" {
			t.Errorf("runtime = %q, want nodejs (no next.config)", result.Runtime)
		}
	})

	t.Run("go", func(t *testing.T) {
		setupTestFixture(t, "go", map[string]string{
			"go.mod":  `module test\n\ngo 1.24`,
			"main.go": `package main\n\nfunc main() {}`,
		})
		result := Detect("testdata/go")
		if result.Runtime != "go" {
			t.Errorf("runtime = %q, want go", result.Runtime)
		}
	})

	t.Run("rust", func(t *testing.T) {
		setupTestFixture(t, "rust", map[string]string{
			"Cargo.toml":  `[package]\nname = "test"\nversion = "0.1.0"\n\n[dependencies]`,
			"src/main.rs": `fn main() {}`,
		})
		result := Detect("testdata/rust")
		if result.Runtime != "rust" {
			t.Errorf("runtime = %q, want rust", result.Runtime)
		}
	})

	t.Run("python", func(t *testing.T) {
		setupTestFixture(t, "python", map[string]string{
			"requirements.txt": "fastapi==0.100.0\nuvicorn==0.23.0",
			"main.py":          `from fastapi import FastAPI\napp = FastAPI()`,
		})
		result := Detect("testdata/python")
		if result.Runtime != "python" {
			t.Errorf("runtime = %q, want python", result.Runtime)
		}
	})

	t.Run("php", func(t *testing.T) {
		setupTestFixture(t, "php", map[string]string{
			"composer.json": `{"require": {"php": "^8.3"}}`,
			"index.php":     `<?php echo "hello";`,
		})
		result := Detect("testdata/php")
		if result.Runtime != "php" {
			t.Errorf("runtime = %q, want php", result.Runtime)
		}
	})

	t.Run("ruby", func(t *testing.T) {
		setupTestFixture(t, "ruby", map[string]string{
			"Gemfile":   `source "https://rubygems.org"\ngem "rack"`,
			"config.ru": `require "rack"\nrun ->(env) { [200, {}, ["hello"]] }`,
		})
		result := Detect("testdata/ruby")
		if result.Runtime != "ruby" {
			t.Errorf("runtime = %q, want ruby", result.Runtime)
		}
	})

	t.Run("java", func(t *testing.T) {
		setupTestFixture(t, "java", map[string]string{
			"pom.xml": `<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>test</artifactId><version>1.0</version></project>`,
			"mvnw":    `#!/bin/sh\nexec maven "$@"`,
		})
		result := Detect("testdata/java")
		if result.Runtime != "java" {
			t.Errorf("runtime = %q, want java", result.Runtime)
		}
	})

	t.Run("dotnet", func(t *testing.T) {
		setupTestFixture(t, "dotnet", map[string]string{
			"global.json": `{"sdk": {"version": "8.0.0"}}`,
			"app.csproj":  `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`,
		})
		result := Detect("testdata/dotnet")
		if result.Runtime != "dotnet" {
			t.Errorf("runtime = %q, want dotnet", result.Runtime)
		}
	})

	t.Run("dotnet-csproj", func(t *testing.T) {
		setupTestFixture(t, "dotnet-csproj", map[string]string{
			"app.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`,
		})
		result := Detect("testdata/dotnet-csproj")
		if result.Runtime != "dotnet" {
			t.Errorf("runtime = %q, want dotnet (csproj fallback)", result.Runtime)
		}
	})

	t.Run("static", func(t *testing.T) {
		setupTestFixture(t, "static", map[string]string{
			"index.html": `<html><body>Hello</body></html>`,
		})
		result := Detect("testdata/static")
		if result.Runtime != "static" {
			t.Errorf("runtime = %q, want static", result.Runtime)
		}
	})

	t.Run("port-override", func(t *testing.T) {
		setupTestFixture(t, "port-override", map[string]string{
			"package.json": `{"name": "test", "main": "index.js"}`,
			"index.js":     `console.log("hello")`,
			"PORT":         "PORT=4000",
		})
		result := Detect("testdata/port-override")
		if result.Port != 4000 {
			t.Errorf("port = %d, want 4000", result.Port)
		}
	})

	t.Run("no-match", func(t *testing.T) {
		setupTestFixture(t, "nomatch", map[string]string{
			"README.md": "# Test",
		})
		result := Detect("testdata/nomatch")
		if result.Runtime != "" {
			t.Errorf("runtime = %q, want empty", result.Runtime)
		}
	})
}

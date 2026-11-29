// Package buildpack identifies an application's runtime from repository files
// and produces a deterministic build specification for the PaaS deploy engine.
package buildpack

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Result describes the detected runtime and its build contract.
type Result struct {
	Runtime      string `json:"runtime"`
	Dockerfile   string `json:"dockerfile"`
	BuildCommand string `json:"build_command"`
	StartCommand string `json:"start_command"`
	Port         int    `json:"port"`
}

type detector struct {
	name  string
	files []string
	spec  Result
}

var detectors = []detector{
	{
		name:  "nextjs",
		files: []string{"next.config.js", "next.config.mjs", "next.config.ts"},
		spec: Result{
			Runtime:      "nextjs",
			Dockerfile:   "FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nRUN npm ci && npm run build\nEXPOSE 3000\nCMD [\"npm\",\"start\"]\n",
			BuildCommand: "npm ci && npm run build",
			StartCommand: "npm start",
			Port:         3000,
		},
	},
	{
		name:  "nodejs",
		files: []string{"package.json"},
		spec: Result{
			Runtime:      "nodejs",
			Dockerfile:   "FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nRUN npm ci --omit=dev\nEXPOSE 3000\nCMD [\"node\",\"index.js\"]\n",
			BuildCommand: "npm ci --omit=dev",
			StartCommand: "node index.js",
			Port:         3000,
		},
	},
	{
		name:  "go",
		files: []string{"go.mod"},
		spec: Result{
			Runtime:      "go",
			Dockerfile:   "FROM golang:1.24-alpine AS build\nWORKDIR /src\nCOPY . .\nRUN CGO_ENABLED=0 go build -o /app/server .\nFROM scratch\nCOPY --from=build /app/server /server\nEXPOSE 8080\nENTRYPOINT [\"/server\"]\n",
			BuildCommand: "CGO_ENABLED=0 go build -o server .",
			StartCommand: "./server",
			Port:         8080,
		},
	},
	{
		name:  "rust",
		files: []string{"Cargo.toml"},
		spec: Result{
			Runtime:      "rust",
			Dockerfile:   "FROM rust:1-bookworm AS build\nWORKDIR /src\nCOPY . .\nRUN cargo build --release\nFROM debian:bookworm-slim\nCOPY --from=build /src/target/release/app /app\nEXPOSE 8080\nENTRYPOINT [\"/app\"]\n",
			BuildCommand: "cargo build --release",
			StartCommand: "./target/release/app",
			Port:         8080,
		},
	},
	{
		name:  "python",
		files: []string{"requirements.txt", "pyproject.toml", "Pipfile"},
		spec: Result{
			Runtime:      "python",
			Dockerfile:   "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nRUN pip install --no-cache-dir -r requirements.txt\nEXPOSE 8000\nCMD [\"python\",\"main.py\"]\n",
			BuildCommand: "pip install --no-cache-dir -r requirements.txt",
			StartCommand: "python main.py",
			Port:         8000,
		},
	},
	{
		name:  "php",
		files: []string{"composer.json", "index.php"},
		spec: Result{
			Runtime:      "php",
			Dockerfile:   "FROM php:8.3-cli\nWORKDIR /app\nCOPY . .\nRUN composer install --no-dev --optimize-autoloader\nEXPOSE 8080\nCMD [\"php\",\"-S\",\"0.0.0.0:8080\",\"-t\",\"/app\"]\n",
			BuildCommand: "composer install --no-dev --optimize-autoloader",
			StartCommand: "php -S 0.0.0.0:8080 -t /app",
			Port:         8080,
		},
	},
	{
		name:  "ruby",
		files: []string{"Gemfile", "config.ru"},
		spec: Result{
			Runtime:      "ruby",
			Dockerfile:   "FROM ruby:3.3-slim\nWORKDIR /app\nCOPY . .\nRUN bundle install --without development test\nEXPOSE 8080\nCMD [\"bundle\",\"exec\",\"rackup\",\"-p\",\"8080\"]\n",
			BuildCommand: "bundle install --without development test",
			StartCommand: "bundle exec rackup -p 8080",
			Port:         8080,
		},
	},
	{
		name:  "java",
		files: []string{"pom.xml", "build.gradle", "build.gradle.kts"},
		spec: Result{
			Runtime:      "java",
			Dockerfile:   "FROM eclipse-temurin:21-jre\nWORKDIR /app\nCOPY . .\nRUN ./mvnw -q package -DskipTests\nEXPOSE 8080\nENTRYPOINT [\"java\",\"-jar\",\"app.jar\"]\n",
			BuildCommand: "./mvnw -q package -DskipTests",
			StartCommand: "java -jar app.jar",
			Port:         8080,
		},
	},
	{
		name:  "dotnet",
		files: []string{"global.json"},
		spec: Result{
			Runtime:      "dotnet",
			Dockerfile:   "FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build\nWORKDIR /src\nCOPY . .\nRUN dotnet publish -c Release -o /app\nFROM mcr.microsoft.com/dotnet/aspnet:8.0\nCOPY --from=build /app /app\nEXPOSE 8080\nWORKDIR /app\nENTRYPOINT [\"dotnet\",\"app.dll\"]\n",
			BuildCommand: "dotnet publish -c Release -o /app",
			StartCommand: "dotnet app.dll",
			Port:         8080,
		},
	},
	{
		name:  "static",
		files: []string{"index.html"},
		spec: Result{
			Runtime:      "static",
			Dockerfile:   "FROM nginx:alpine\nCOPY . /usr/share/nginx/html\nEXPOSE 80\n",
			BuildCommand: "",
			StartCommand: "nginx -g 'daemon off;'",
			Port:         80,
		},
	},
}

// Detect inspects dir and returns the first matching runtime contract.
// .NET projects without global.json are matched by a .csproj or .sln file.
func Detect(dir string) Result {
	entries := listFiles(dir)
	for _, d := range detectors {
		for _, marker := range d.files {
			if _, ok := entries[marker]; ok {
				if d.name == "nextjs" && !isNextProject(dir, entries) {
					continue
				}
				return overridePort(d.spec, readPort(dir))
			}
		}
	}
	for name := range entries {
		if strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".sln") {
			// Find dotnet detector by name instead of brittle index
			var d detector
			for _, det := range detectors {
				if det.name == "dotnet" {
					d = det
					break
				}
			}
			return overridePort(d.spec, readPort(dir))
		}
	}
	return Result{}
}

func isNextProject(dir string, entries map[string]bool) bool {
	if entries["next.config.js"] || entries["next.config.mjs"] || entries["next.config.ts"] {
		return true
	}
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return false
	}
	return strings.Contains(string(data), `"next"`)
}

func listFiles(dir string) map[string]bool {
	found := make(map[string]bool)
	items, err := os.ReadDir(dir)
	if err != nil {
		return found
	}
	for _, item := range items {
		if !item.IsDir() {
			found[item.Name()] = true
		}
	}
	return found
}

func readPort(dir string) int {
	for _, name := range []string{"PORT", ".env"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
			if strings.HasPrefix(line, "PORT=") {
				port, err := strconv.Atoi(strings.Trim(strings.TrimPrefix(line, "PORT="), "\"'"))
				if err == nil && port > 0 && port < 65536 {
					return port
				}
			}
		}
	}
	return 0
}

func overridePort(spec Result, port int) Result {
	if port == 0 {
		return spec
	}
	spec.Port = port
	spec.Dockerfile = strings.Replace(spec.Dockerfile, strconv.Itoa(defaultPort(spec.Runtime)), strconv.Itoa(port), 1)
	spec.StartCommand = strings.Replace(spec.StartCommand, strconv.Itoa(defaultPort(spec.Runtime)), strconv.Itoa(port), 1)
	return spec
}

func defaultPort(runtime string) int {
	for _, d := range detectors {
		if d.name == runtime {
			return d.spec.Port
		}
	}
	return 0
}

// Runtimes returns the sorted names of every supported runtime.
func Runtimes() []string {
	names := make([]string, 0, len(detectors))
	for _, d := range detectors {
		names = append(names, d.name)
	}
	sort.Strings(names)
	return names
}

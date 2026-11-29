package compose

import (
	"gopkg.in/yaml.v3"
	"testing"
)

func TestParse(t *testing.T) {
	data := []byte("version: \"3.8\"\nservices:\n  web:\n    image: nginx:latest\n    ports:\n      - \"8080:80\"\n    environment:\n      - FOO=bar\n      - MW_APP_ID=test-app\n    volumes:\n      - mydata:/data\n    networks:\n      - frontend\n    restart: unless-stopped\n    depends_on:\n      - db\n  db:\n    image: postgres:15\n    environment:\n      POSTGRES_PASSWORD: secret\nnetworks:\n  frontend:\nvolumes:\n  mydata:\n")
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if f.Version != "3.8" {
		t.Errorf("Version = %q, want %q", f.Version, "3.8")
	}
	if len(f.Services) != 2 {
		t.Errorf("len(Services) = %d, want 2", len(f.Services))
	}
	if _, ok := f.Services["web"]; !ok {
		t.Error("service 'web' not found")
	}
	if _, ok := f.Services["db"]; !ok {
		t.Error("service 'db' not found")
	}
	if len(f.Networks) != 1 || f.Networks[0] != "frontend" {
		t.Errorf("Networks = %v, want [frontend]", f.Networks)
	}
	if _, ok := f.Volumes["mydata"]; !ok {
		t.Errorf("Volumes = %v, want key mydata", f.Volumes)
	}
}

func TestParseValidatesServices(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{
			name: "no services",
			data: []byte(`version: "3.8"
services: {}`),
			wantErr: true,
		},
		{
			name: "missing image",
			data: []byte(`version: "3.8"
services:
  web:
    build: .`),
			wantErr: true,
		},
		{
			name: "build not allowed",
			data: []byte(`version: "3.8"
services:
  web:
    image: nginx
    build: .`),
			wantErr: true,
		},
		{
			name: "valid",
			data: []byte(`version: "3.8"
services:
  web:
    image: nginx`),
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Parse(tt.data)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			err = f.Validate()
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateForBuild(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    build: .
    image: nginx`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.ValidateForBuild()
	if err != nil {
		t.Errorf("ValidateForBuild failed: %v", err)
	}
}

func TestValidateRejectsBindMounts(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    volumes:
      - /host/path:/container/path`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for bind mount, got nil")
	}
}

func TestNormalizedServices(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
  db:
    image: postgres`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	normalized := f.NormalizedServices()
	if len(normalized) != 2 {
		t.Errorf("len(NormalizedServices) = %d, want 2", len(normalized))
	}
	if normalized[0].Name != "db" || normalized[1].Name != "web" {
		t.Errorf("services not sorted: %v", normalized)
	}
}

func TestSecurityRejectsPrivileged(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    privileged: true`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for privileged, got nil")
	}
}

func TestSecurityRejectsHostNetwork(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    network_mode: host`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for host network, got nil")
	}
}

func TestSecurityRejectsHostPID(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    pid: host`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for host pid, got nil")
	}
}

func TestSecurityRejectsHostIPC(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    ipc: host`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for host ipc, got nil")
	}
}

func TestSecurityRejectsHostUTS(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    uts: host`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for host uts, got nil")
	}
}

func TestSecurityRejectsUnallowedCapAdd(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    cap_add:
      - SYS_ADMIN`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for SYS_ADMIN cap_add, got nil")
	}
}

func TestSecurityRejectsDockerSocket(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for docker socket mount, got nil")
	}
}

func TestSecurityAllowsValidCapAdd(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    cap_add:
      - NET_ADMIN`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err != nil {
		t.Errorf("unexpected error for NET_ADMIN: %v", err)
	}
}

func TestSecurityAllowsNoNewPrivileges(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    security_opt:
      - no-new-privileges`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err != nil {
		t.Errorf("unexpected error for no-new-privileges: %v", err)
	}
}

func TestSecurityRejectsWeakSecurityOpt(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    security_opt:
      - apparmor:unconfined`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for weak security_opt, got nil")
	}
}

func TestSecurityRejectsVolumesFrom(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    volumes_from:
      - other`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for volumes_from, got nil")
	}
}

func TestSecurityRejectsUnallowedDevices(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    devices:
      - /dev/sda`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for unallowed device, got nil")
	}
}

func TestSecurityAllowsGrantableDevices(t *testing.T) {
	tests := []string{
		"/dev/dri",
		"/dev/ttyUSB0",
		"/dev/ttyACM0",
		"/dev/video0",
	}
	for _, dev := range tests {
		t.Run(dev, func(t *testing.T) {
			data := []byte(`version: "3.8"
services:
  web:
    image: nginx
    devices:
      - ` + dev)
			f, err := Parse(data)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			err = f.Validate()
			if err != nil {
				t.Errorf("unexpected error for %s: %v", dev, err)
			}
		})
	}
}

func TestInterpolateBasic(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		vars     map[string]string
		expected string
	}{
		{"simple", "hello ${FOO}", map[string]string{"FOO": "world"}, "hello world"},
		{"missing", "hello ${FOO}", map[string]string{}, "hello ${FOO}"},
		{"default", "hello ${FOO:-world}", map[string]string{}, "hello world"},
		{"default with value", "hello ${FOO:-world}", map[string]string{"FOO": "there"}, "hello there"},
		{"empty var with default", "hello ${FOO:-world}", map[string]string{"FOO": ""}, "hello world"},
		{"required missing", "hello ${FOO?required}", map[string]string{}, ""},
		{"required present", "hello ${FOO?required}", map[string]string{"FOO": "world"}, "hello world"},
		{"plus present", "hello ${FOO+world}", map[string]string{"FOO": "there"}, "hello world"},
		{"plus missing", "hello ${FOO+world}", map[string]string{}, "hello "},
		{"escape", "hello $$FOO", map[string]string{}, "hello $FOO"},
		{"nested default", "hello ${FOO:-${BAR:-world}}", map[string]string{}, "hello world"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var warnings []string
			out, err := InterpolateValue(tt.input, tt.vars, func(w string) { warnings = append(warnings, w) })
			if tt.name == "required missing" {
				if err == nil {
					t.Error("expected error for required missing, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("InterpolateValue error: %v", err)
			}
			if out != tt.expected {
				t.Errorf("output = %q, want %q", out, tt.expected)
			}
		})
	}
}

func TestInterpolateMWMagicVars(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"APP_ID", "app=${MW_APP_ID}", "app=my-app"},
		{"TENANT_ID", "tenant=${MW_TENANT_ID}", "tenant=my-tenant"},
		{"DOMAIN", "domain=${MW_DOMAIN}", "domain=example.com"},
		{"INTERNAL_SECRET", "secret=${MW_INTERNAL_SECRET}", "secret=supersecret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var warnings []string
			mwVars := map[string]string{
				"MW_APP_ID":          "my-app",
				"MW_TENANT_ID":       "my-tenant",
				"MW_DOMAIN":          "example.com",
				"MW_INTERNAL_SECRET": "supersecret",
			}
			out, err := InterpolateValue(tt.input, mwVars, func(w string) { warnings = append(warnings, w) })
			if err != nil {
				t.Fatalf("InterpolateValue error: %v", err)
			}
			if out != tt.expected {
				t.Errorf("output = %q, want %q", out, tt.expected)
			}
		})
	}
}

func TestFindMagicVars(t *testing.T) {
	tests := []struct {
		input    string
		expected []MagicVar
	}{
		{
			input: "${MW_APP_ID}",
			expected: []MagicVar{
				{Token: "${MW_APP_ID}", Kind: "APP_ID", Key: "", HasDefault: false, Generatable: false},
			},
		},
		{
			input: "${MW_TENANT_ID:-default}",
			expected: []MagicVar{
				{Token: "${MW_TENANT_ID:-default}", Kind: "TENANT_ID", Key: "", Default: "default", HasDefault: true, Generatable: false},
			},
		},
		{
			input: "${MW_PASSWORD_32_API_KEY}",
			expected: []MagicVar{
				{Token: "${MW_PASSWORD_32_API_KEY}", Kind: "PASSWORD", Key: "API_KEY", Length: 32, HasDefault: false, Generatable: true},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			vars := FindMagicVars(tt.input)
			if len(vars) != len(tt.expected) {
				t.Fatalf("len(vars) = %d, want %d", len(vars), len(tt.expected))
			}
			for i, v := range vars {
				if v.Token != tt.expected[i].Token ||
					v.Kind != tt.expected[i].Kind ||
					v.Key != tt.expected[i].Key ||
					v.Length != tt.expected[i].Length ||
					v.HasDefault != tt.expected[i].HasDefault ||
					v.Generatable != tt.expected[i].Generatable {
					t.Errorf("vars[%d] = %+v, want %+v", i, v, tt.expected[i])
				}
			}
		})
	}
}

func TestGenerateValue(t *testing.T) {
	tests := []struct {
		kind   string
		length int
	}{
		{"PASSWORD", 32},
		{"USER", 16},
		{"HEX", 64},
		{"BASE64", 32},
		{"REALBASE64", 32},
		{"BASE64BYTES", 32},
	}
	for _, tt := range tests {
		t.Run(tt.kind, func(t *testing.T) {
			val, err := GenerateValue(tt.kind, tt.length)
			if err != nil {
				t.Fatalf("GenerateValue error: %v", err)
			}
			if val == "" {
				t.Error("generated value is empty")
			}
			if tt.kind == "HEX" && len(val) != tt.length {
				t.Errorf("HEX length = %d, want %d", len(val), tt.length)
			}
		})
	}
}

func TestDependsOnCycle(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  a:
    image: nginx
    depends_on:
      - b
  b:
    image: nginx
    depends_on:
      - a`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for depends_on cycle, got nil")
	}
}

func TestDependsOnSelf(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  a:
    image: nginx
    depends_on:
      - a`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for self-depends_on, got nil")
	}
}

func TestDependsOnMissing(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  a:
    image: nginx
    depends_on:
      - b`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for missing depends_on, got nil")
	}
}

func TestUnsupportedTopLevel(t *testing.T) {
	data := []byte(`version: "3.8"
services:
  web:
    image: nginx
configs:
  myconfig:
    external: true`)
	f, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	err = f.Validate()
	if err == nil {
		t.Error("expected error for unsupported configs, got nil")
	}
}

func TestParsePorts(t *testing.T) {
	tests := []struct {
		input    string
		hostPort int
		contPort int
		protocol string
		wantErr  bool
	}{
		{"8080", 0, 8080, "", false},
		{"8080:80", 8080, 80, "", false},
		{"8080:80/udp", 8080, 80, "udp", false},
		{"8080/tcp", 0, 8080, "", false},
		{"192.168.1.1:8080:80", 0, 0, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			var p Port
			node := &yaml.Node{Kind: yaml.ScalarNode, Value: tt.input}
			err := p.UnmarshalYAML(node)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if !tt.wantErr {
				if p.HostPort != tt.hostPort {
					t.Errorf("HostPort = %d, want %d", p.HostPort, tt.hostPort)
				}
				if p.ContainerPort != tt.contPort {
					t.Errorf("ContainerPort = %d, want %d", p.ContainerPort, tt.contPort)
				}
				if p.Protocol != tt.protocol {
					t.Errorf("Protocol = %q, want %q", p.Protocol, tt.protocol)
				}
			}
		})
	}
}

func TestServiceHostViolations(t *testing.T) {
	h := HostAccess{
		Privileged:  true,
		NetworkMode: "host",
		Pid:         "host",
		CapAdd:      []string{"SYS_ADMIN"},
		Devices:     []any{"/dev/sda"},
		SecurityOpt: []string{"apparmor:unconfined"},
		VolumesFrom: []string{"other"},
	}
	violations := ServiceHostViolations(h, []string{"/var/run/docker.sock"})
	if len(violations) == 0 {
		t.Error("expected violations, got none")
	}
}

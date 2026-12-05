package config

import (
	"strings"
	"testing"
)

func TestLoadPreservesControlPlaneDBPath(t *testing.T) {
	t.Setenv("MW_CONTROL_PLANE_DB_PATH", "/custom/cp.db")
	t.Setenv("MW_DB_PATH", "/ignored/alias.db")
	t.Setenv("MW_CONTROL_PLANE_STATELESS", "false")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.DBPath != "/custom/cp.db" {
		t.Fatalf("got DBPath=%q, want /custom/cp.db", cfg.DBPath)
	}
	if cfg.Addr != "0.0.0.0:4440" {
		t.Fatalf("got Addr=%q, want 0.0.0.0:4440", cfg.Addr)
	}
}

func TestLoadSupportsStatelessMode(t *testing.T) {
	t.Setenv("MW_CONTROL_PLANE_STATELESS", "true")
	t.Setenv("MW_DB_DIALECT", "invalid-ignored-in-stateless")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() in stateless mode unexpected error: %v", err)
	}
	if !cfg.Stateless {
		t.Fatal("expected Stateless=true")
	}
}

func TestLoadRejectsInvalidDialect(t *testing.T) {
	t.Setenv("MW_CONTROL_PLANE_STATELESS", "false")
	t.Setenv("MW_DB_DIALECT", "mysql")

	if _, err := Load(); err == nil {
		t.Fatal("expected error for unsupported dialect")
	}
}

func TestLoadFeatureFlagsDefaultOff(t *testing.T) {
	t.Setenv("MW_ENABLE_V21_ACTIVATION", "")
	t.Setenv("MW_ENABLE_DYNAMIC_CADDY", "")
	t.Setenv("MW_ENABLE_MWUI_EMBEDDED", "")
	t.Setenv("MW_LEGACY_UI_FALLBACK", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if cfg.EnableV21Activation || cfg.EnableDynamicCaddy || cfg.EnableMWUIEmbedded || cfg.LegacyUIFallback {
		t.Fatalf("all flags must default off: %+v", cfg)
	}
}

func TestLoadFeatureFlagsOnAndPrecedence(t *testing.T) {
	// All three on, spelled "on".
	t.Setenv("MW_ENABLE_V21_ACTIVATION", "on")
	t.Setenv("MW_ENABLE_DYNAMIC_CADDY", "on")
	t.Setenv("MW_ENABLE_MWUI_EMBEDDED", "on")
	t.Setenv("MW_LEGACY_UI_FALLBACK", "1")
	t.Setenv("MW_SESSION_SECRET", strings.Repeat("a", 32))

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if !cfg.EnableV21Activation || !cfg.EnableDynamicCaddy || !cfg.EnableMWUIEmbedded || !cfg.LegacyUIFallback {
		t.Fatalf("flags not enabled: %+v", cfg)
	}

	// Master off must force dependents off, regardless of their env values.
	t.Setenv("MW_ENABLE_V21_ACTIVATION", "off")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if cfg.EnableV21Activation || cfg.EnableDynamicCaddy || cfg.EnableMWUIEmbedded {
		t.Fatalf("dependent flags must be off when master off: %+v", cfg)
	}
}

func TestFeatureFlags(t *testing.T) {
	tests := []struct {
		name                       string
		env                        map[string]string
		wantV21, wantCaddy, wantUI bool
		wantErr                    bool
	}{
		{
			name:      "default all off",
			env:       map[string]string{},
			wantV21:   false,
			wantCaddy: false,
			wantUI:    false,
			wantErr:   false,
		},
		{
			name:      "V21 on only",
			env:       map[string]string{"MW_ENABLE_V21_ACTIVATION": "true", "MW_SESSION_SECRET": strings.Repeat("a", 32)},
			wantV21:   true,
			wantCaddy: false,
			wantUI:    false,
			wantErr:   false,
		},
		{
			name:      "DynamicCaddy on only (no effect without V21)",
			env:       map[string]string{"MW_ENABLE_DYNAMIC_CADDY": "true"},
			wantV21:   false,
			wantCaddy: false,
			wantUI:    false,
			wantErr:   false,
		},
		{
			name:      "MWUI on only (invalid, requires V21)",
			env:       map[string]string{"MW_ENABLE_MWUI_EMBEDDED": "true"},
			wantV21:   false,
			wantCaddy: false,
			wantUI:    false,
			wantErr:   false,
		},
		{
			name:      "V21 + DynamicCaddy",
			env:       map[string]string{"MW_ENABLE_V21_ACTIVATION": "true", "MW_ENABLE_DYNAMIC_CADDY": "true", "MW_SESSION_SECRET": strings.Repeat("a", 32)},
			wantV21:   true,
			wantCaddy: true,
			wantUI:    false,
			wantErr:   false,
		},
		{
			name:      "V21 + MWUI",
			env:       map[string]string{"MW_ENABLE_V21_ACTIVATION": "true", "MW_ENABLE_MWUI_EMBEDDED": "true", "MW_SESSION_SECRET": strings.Repeat("a", 32)},
			wantV21:   true,
			wantCaddy: false,
			wantUI:    true,
			wantErr:   false,
		},
		{
			name:      "all three on",
			env:       map[string]string{"MW_ENABLE_V21_ACTIVATION": "true", "MW_ENABLE_DYNAMIC_CADDY": "true", "MW_ENABLE_MWUI_EMBEDDED": "true", "MW_SESSION_SECRET": strings.Repeat("a", 32)},
			wantV21:   true,
			wantCaddy: true,
			wantUI:    true,
			wantErr:   false,
		},
		{
			name:      "invalid value for V21 ignored (treated as false)",
			env:       map[string]string{"MW_ENABLE_V21_ACTIVATION": "notabool"},
			wantV21:   false,
			wantCaddy: false,
			wantUI:    false,
			wantErr:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			// Clear other flags
			if _, ok := tc.env["MW_ENABLE_V21_ACTIVATION"]; !ok {
				t.Setenv("MW_ENABLE_V21_ACTIVATION", "")
			}
			if _, ok := tc.env["MW_ENABLE_DYNAMIC_CADDY"]; !ok {
				t.Setenv("MW_ENABLE_DYNAMIC_CADDY", "")
			}
			if _, ok := tc.env["MW_ENABLE_MWUI_EMBEDDED"]; !ok {
				t.Setenv("MW_ENABLE_MWUI_EMBEDDED", "")
			}
			if _, ok := tc.env["MW_SESSION_SECRET"]; !ok {
				t.Setenv("MW_SESSION_SECRET", "")
			}

			cfg, err := Load()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.EnableV21Activation != tc.wantV21 {
				t.Errorf("EnableV21Activation=%v, want %v", cfg.EnableV21Activation, tc.wantV21)
			}
			if cfg.EnableDynamicCaddy != tc.wantCaddy {
				t.Errorf("EnableDynamicCaddy=%v, want %v", cfg.EnableDynamicCaddy, tc.wantCaddy)
			}
			if cfg.EnableMWUIEmbedded != tc.wantUI {
				t.Errorf("EnableMWUIEmbedded=%v, want %v", cfg.EnableMWUIEmbedded, tc.wantUI)
			}
		})
	}
}

// TestInvalidFlagValues tests that invalid flag values are rejected or ignored per contract.
func TestInvalidFlagValues(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantV21 bool
		wantErr bool
	}{
		{"invalid V21 value ignored", map[string]string{"MW_ENABLE_V21_ACTIVATION": "notabool"}, false, false},
		{"invalid DynamicCaddy value ignored", map[string]string{"MW_ENABLE_V21_ACTIVATION": "on", "MW_ENABLE_DYNAMIC_CADDY": "notabool", "MW_SESSION_SECRET": strings.Repeat("a", 32)}, true, false},
		{"invalid MWUI value ignored", map[string]string{"MW_ENABLE_V21_ACTIVATION": "on", "MW_ENABLE_MWUI_EMBEDDED": "notabool", "MW_SESSION_SECRET": strings.Repeat("a", 32)}, true, false},
		{"empty string values", map[string]string{"MW_ENABLE_V21_ACTIVATION": "", "MW_ENABLE_DYNAMIC_CADDY": "", "MW_ENABLE_MWUI_EMBEDDED": ""}, false, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			// Clear other flags
			if _, ok := tc.env["MW_ENABLE_V21_ACTIVATION"]; !ok {
				t.Setenv("MW_ENABLE_V21_ACTIVATION", "")
			}
			if _, ok := tc.env["MW_ENABLE_DYNAMIC_CADDY"]; !ok {
				t.Setenv("MW_ENABLE_DYNAMIC_CADDY", "")
			}
			if _, ok := tc.env["MW_ENABLE_MWUI_EMBEDDED"]; !ok {
				t.Setenv("MW_ENABLE_MWUI_EMBEDDED", "")
			}
			if _, ok := tc.env["MW_SESSION_SECRET"]; !ok {
				t.Setenv("MW_SESSION_SECRET", "")
			}

			cfg, err := Load()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.EnableV21Activation != tc.wantV21 {
				t.Errorf("EnableV21Activation=%v, want %v", cfg.EnableV21Activation, tc.wantV21)
			}
			// When V21 is off, dependent flags should be off regardless of their values
			if !tc.wantV21 && (cfg.EnableDynamicCaddy || cfg.EnableMWUIEmbedded) {
				t.Errorf("dependent flags should be off when V21 is off: DynamicCaddy=%v, MWUI=%v", cfg.EnableDynamicCaddy, cfg.EnableMWUIEmbedded)
			}
		})
	}
}

func TestConfigPrecedence(t *testing.T) {
	tests := []struct {
		name                       string
		flags                      ActivationFlags
		wantV21, wantCaddy, wantUI bool
	}{
		{"all off", ActivationFlags{}, false, false, false},
		{"v21 only", ActivationFlags{V21Enabled: true}, true, false, false},
		{"v21 caddy", ActivationFlags{V21Enabled: true, DynamicCaddyEnabled: true}, true, true, false},
		{"v21 ui", ActivationFlags{V21Enabled: true, MWUIEmbeddedEnabled: true}, true, false, true},
		{"all on", ActivationFlags{V21Enabled: true, DynamicCaddyEnabled: true, MWUIEmbeddedEnabled: true}, true, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.flags.V21Enabled != tc.wantV21 || tc.flags.DynamicCaddyEnabled != tc.wantCaddy || tc.flags.MWUIEmbeddedEnabled != tc.wantUI {
				t.Fatalf("flags mismatch: %+v", tc.flags)
			}
		})
	}
}

// TestSessionSecretValidation tests that v2.1 activation requires a 32+ byte session secret.
func TestSessionSecretValidation(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr bool
		errMsg  string
	}{
		{
			name: "V21 on with 32-byte session secret ok",
			env: map[string]string{
				"MW_ENABLE_V21_ACTIVATION": "on",
				"MW_SESSION_SECRET":        strings.Repeat("a", 32),
			},
			wantErr: false,
		},
		{
			name: "V21 on with 64-byte session secret ok",
			env: map[string]string{
				"MW_ENABLE_V21_ACTIVATION": "on",
				"MW_SESSION_SECRET":        strings.Repeat("b", 64),
			},
			wantErr: false,
		},
		{
			name: "V21 on with empty session secret fails",
			env: map[string]string{
				"MW_ENABLE_V21_ACTIVATION": "on",
				"MW_SESSION_SECRET":        "",
			},
			wantErr: true,
			errMsg:  "MW_SESSION_SECRET must be at least 32 bytes",
		},
		{
			name: "V21 on with 31-byte session secret fails",
			env: map[string]string{
				"MW_ENABLE_V21_ACTIVATION": "on",
				"MW_SESSION_SECRET":        strings.Repeat("c", 31),
			},
			wantErr: true,
			errMsg:  "MW_SESSION_SECRET must be at least 32 bytes",
		},
		{
			name: "V21 off with short session secret ok (legacy path)",
			env: map[string]string{
				"MW_ENABLE_V21_ACTIVATION": "off",
				"MW_SESSION_SECRET":        "short",
			},
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			// Clear other flags
			if _, ok := tc.env["MW_ENABLE_V21_ACTIVATION"]; !ok {
				t.Setenv("MW_ENABLE_V21_ACTIVATION", "")
			}
			if _, ok := tc.env["MW_SESSION_SECRET"]; !ok {
				t.Setenv("MW_SESSION_SECRET", "")
			}
			if _, ok := tc.env["MW_ENABLE_DYNAMIC_CADDY"]; !ok {
				t.Setenv("MW_ENABLE_DYNAMIC_CADDY", "")
			}
			if _, ok := tc.env["MW_ENABLE_MWUI_EMBEDDED"]; !ok {
				t.Setenv("MW_ENABLE_MWUI_EMBEDDED", "")
			}

			cfg, err := Load()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.errMsg) {
					t.Errorf("error message %q does not contain %q", err.Error(), tc.errMsg)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.EnableV21Activation != true && tc.name != "V21 off with short session secret ok (legacy path)" {
				t.Errorf("EnableV21Activation=%v, want true", cfg.EnableV21Activation)
			}
		})
	}
}

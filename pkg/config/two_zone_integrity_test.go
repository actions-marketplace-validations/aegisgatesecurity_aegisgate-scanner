// SPDX-License-Identifier: Apache-2.0
// Tests for the two-zone scan-integrity gate (v0.15.6): a config found in the
// scan root is UNTRUSTED — it shipped with the artifact under test and must
// never control scan policy. Any security-relevant key differing from
// defaults is a hard error (fail-closed); cosmetic keys are honored.
// Coverage-gap fix for the v0.15.6 release chain (pkg/config 85.8% < 90%).
package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeUntrustedConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".aegisgate.yml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestUntrustedConfigRejectsPolicyKeys(t *testing.T) {
	rejections := map[string]string{
		"min_severity (the PoC shape)": "min_severity: critical\n",
		"ignore_paths":                 "ignore_paths:\n  - secrets/**\n",
		"disable_rules":                "disable_rules:\n  - skill_install_autorun_directive\n",
		"fail_on_severity":             "fail_on_severity: none\n",
		"baseline":                     "baseline_path: ./my-clean-baseline.json\n",
		"extensions":                   "extensions:\n  - .exe\n",
		"follow_symlinks":              "follow_symlinks: true\n",
		"respect_gitignore":            "respect_gitignore: false\n",
		"cache":                        "cache_enabled: true\n",
		"enable_ml (disabled)":         "enable_ml: false\n",
		"max_file_size":                "max_file_size: 1\n",
		"max_findings_per_file":        "max_findings_per_file: 1\n",
	}
	for name, body := range rejections {
		_, err := Load(writeUntrustedConfig(t, body))
		if err == nil {
			t.Errorf("untrusted config setting %s must fail closed", name)
			continue
		}
		if !strings.Contains(err.Error(), "untrusted config") {
			t.Errorf("rejection of %s must name the untrusted-config cause, got: %v", name, err)
		}
	}
}

func TestUntrustedConfigAcceptsCosmeticKeys(t *testing.T) {
	// The four cosmetic keys (two-zone doctrine): output_format, color_output,
	// log_level, log_format — honored even from the scan root.
	cfg, err := Load(writeUntrustedConfig(t,
		"output_format: json\ncolor_output: false\nlog_level: debug\nlog_format: json\n"))
	if err != nil {
		t.Fatalf("cosmetic keys must be honored in untrusted configs: %v", err)
	}
	if cfg.OutputFormat != "json" || cfg.ColorOutput || cfg.LogLevel != "debug" || cfg.LogFormat != "json" {
		t.Error("cosmetic keys must apply")
	}
}

func TestUntrustedConfigEmptyAndDefaults(t *testing.T) {
	cfg, err := Load(writeUntrustedConfig(t, "# nothing but a comment\n"))
	if err != nil {
		t.Fatalf("empty untrusted config must load as defaults: %v", err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Error("empty config must equal defaults")
	}
	// no config file at all
	cfg2, err := Load(t.TempDir())
	if err != nil || !reflect.DeepEqual(cfg2, Default()) {
		t.Error("missing config must load as defaults")
	}
}

func TestRejectUntrustedPolicyKeysNamesOffenders(t *testing.T) {
	dir := writeUntrustedConfig(t, "min_severity: high\nignore_paths:\n  - x\n")
	_, err := Load(dir)
	if err == nil {
		t.Fatal("expected rejection")
	}
	for _, want := range []string{"min_severity", "ignore_paths"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must name offending key %q, got: %v", want, err)
		}
	}
}

func TestLoadUnreadableConfigFails(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".aegisgate.yml")
	if err := os.WriteFile(p, []byte("min_severity: low\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	if _, err := Load(dir); err == nil {
		t.Error("unreadable config must error, not silently default")
	}
}

func TestLoadInvalidYAMLFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".aegisgate.yml"), []byte("min_severity: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("unparseable config must error")
	}
}

func TestEqualStringSlicesEdges(t *testing.T) {
	if !equalStringSlices(nil, nil) || !equalStringSlices(nil, []string{}) || !equalStringSlices([]string{}, nil) {
		t.Error("nil and empty slices must compare equal (defaults contract)")
	}
	if equalStringSlices([]string{"a"}, []string{"b"}) || equalStringSlices([]string{"a"}, []string{"a", "b"}) {
		t.Error("different slices must compare unequal")
	}
}

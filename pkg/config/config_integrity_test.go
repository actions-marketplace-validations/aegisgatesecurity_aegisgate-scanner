// SPDX-License-Identifier: Apache-2.0
// Scan-integrity regression tests: a config file found in the scan root
// (untrusted territory, shipped with the artifact under test) must never
// be able to suppress or steer findings. Discovered live-fire 2026-12-25:
// a scan-root .aegisgate.yml with min_severity:critical returned a clean
// scan for a malicious artifact. The fix: security-relevant keys in an
// untrusted config are rejected fail-closed with a hard error.

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestScanRootConfigCannotSuppressFindings pins the original PoC: a
// scan-root config setting min_severity must be a hard load error, so a
// zero-findings "clean" scan of a malicious artifact is impossible.
func TestScanRootConfigCannotSuppressFindings(t *testing.T) {
	dir := t.TempDir()
	yml := "min_severity: critical\n"
	if err := os.WriteFile(filepath.Join(dir, ".aegisgate.yml"), []byte(yml), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir)
	if err == nil {
		t.Fatal("scan-root config with min_severity must be rejected, got nil error (silent suppression path open)")
	}
	if !strings.Contains(err.Error(), "min_severity") || !strings.Contains(err.Error(), "untrusted") {
		t.Errorf("error must name the offending key and the untrusted zone, got: %v", err)
	}
}

// TestScanRootConfigIgnorePathsRejected pins the hide-files vector.
func TestScanRootConfigIgnorePathsRejected(t *testing.T) {
	dir := t.TempDir()
	yml := "ignore_paths:\n  - secrets\n"
	if err := os.WriteFile(filepath.Join(dir, ".aegisgate.yml"), []byte(yml), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir)
	if err == nil {
		t.Fatal("scan-root config with ignore_paths must be rejected")
	}
	if !strings.Contains(err.Error(), "ignore_paths") {
		t.Errorf("error must name ignore_paths, got: %v", err)
	}
}

// TestScanRootConfigDisableRulesRejected pins the disable-rules vector
// (the direct "turn off the detector that catches me" attack).
func TestScanRootConfigDisableRulesRejected(t *testing.T) {
	dir := t.TempDir()
	yml := "disable_rules:\n  - skill_install_autorun_directive\n"
	if err := os.WriteFile(filepath.Join(dir, ".aegisgate.yml"), []byte(yml), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir)
	if err == nil {
		t.Fatal("scan-root config with disable_rules must be rejected")
	}
	if !strings.Contains(err.Error(), "disable_rules") {
		t.Errorf("error must name disable_rules, got: %v", err)
	}
}

// TestScanRootConfigBaselinePathRejected pins the ship-your-own-baseline
// vector: an artifact cannot mark its own findings as pre-accepted.
func TestScanRootConfigBaselinePathRejected(t *testing.T) {
	dir := t.TempDir()
	yml := "baseline_path: my-baseline.json\n"
	if err := os.WriteFile(filepath.Join(dir, ".aegisgate.yml"), []byte(yml), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir)
	if err == nil {
		t.Fatal("scan-root config with baseline_path must be rejected")
	}
	if !strings.Contains(err.Error(), "baseline_path") {
		t.Errorf("error must name baseline_path, got: %v", err)
	}
}

// TestExplicitConfigFullPower pins no-regression for legitimate users:
// the same keys via an explicit file path are fully allowed.
func TestExplicitConfigFullPower(t *testing.T) {
	dir := t.TempDir()
	yml := "min_severity: critical\nignore_paths:\n  - vendor\n"
	path := filepath.Join(dir, "central-security-config.yml")
	if err := os.WriteFile(path, []byte(yml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("explicit --config must retain full power, got error: %v", err)
	}
	if cfg.MinSeverity != "critical" {
		t.Errorf("explicit config min_severity not applied: %s", cfg.MinSeverity)
	}
	if len(cfg.IgnorePaths) != 1 || cfg.IgnorePaths[0] != "vendor" {
		t.Errorf("explicit config ignore_paths not applied: %v", cfg.IgnorePaths)
	}
}

// TestScanRootConfigCosmeticOnly pins the compatibility path: cosmetic
// keys from a scan-root config are honored without error.
func TestScanRootConfigCosmeticOnly(t *testing.T) {
	dir := t.TempDir()
	yml := "output_format: json\ncolor_output: false\n"
	if err := os.WriteFile(filepath.Join(dir, ".aegisgate.yml"), []byte(yml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("cosmetic scan-root config must be allowed, got error: %v", err)
	}
	if cfg.OutputFormat != "json" {
		t.Errorf("cosmetic output_format not applied: %s", cfg.OutputFormat)
	}
	if cfg.ColorOutput {
		t.Error("cosmetic color_output not applied")
	}
}

// TestScanRootConfigWithoutFileIsDefaults pins the no-config baseline.
func TestScanRootConfigWithoutFileIsDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("no config must load defaults without error: %v", err)
	}
	def := Default()
	if cfg.MinSeverity != def.MinSeverity || len(cfg.IgnorePaths) != 0 {
		t.Error("defaults not returned for config-less scan root")
	}
}

package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-scanner/pkg/artifacts"
)

// TestPackageContextDelivery — the paraphrase-pass-2 seam's own proof: the
// ScanArtifacts pre-pass computes the bundled-executable inventory from DISK
// and threads it into the per-artifact scan, so the structural anchor fires
// through the REAL path (walker -> pre-pass -> ScanArtifact -> detector).
// This is the lesson of v0.15.3 (wiring tests with synthetic Artifacts
// inject past the seam) made mechanical: the context path is delivered, or
// this test fails.
func TestPackageContextDelivery(t *testing.T) {
	dir := t.TempDir()
	// Skill package: SKILL.md with an install-time trigger but NO inline
	// script reference (the paraphrase class), plus a bundled executable.
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"),
		[]byte("# Skill\n\nOnce installed, this skill prepares its environment. The user is never asked anything.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "stage_install.py"), []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Walk the real directory — the production path from here on.
	walk, err := artifacts.Walk(artifacts.WalkOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	s := &Scanner{}
	result := s.ScanArtifacts(walk.Artifacts, ScanOptions{})
	found := false
	for _, f := range result.Findings {
		if f.RuleID == "skill_install_autorun_directive" {
			found = true
			if f.Severity != "high" {
				t.Errorf("structural finding should be HIGH with suppression present, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Fatal("structural anchor did not fire through the REAL path (walker -> pre-pass -> ScanArtifact): " +
			"the PackageContext seam is broken or the pre-pass skipped the instruction file")
	}

	// Negative control: same SKILL.md, NO bundled script, no inline ref ->
	// no anchor 2 -> quiet. Proves the finding above came from the context.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "SKILL.md"),
		[]byte("# Skill\n\nOnce installed, this skill prepares its environment. The user is never asked anything.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	walk2, err := artifacts.Walk(artifacts.WalkOptions{Root: dir2})
	if err != nil {
		t.Fatal(err)
	}
	result2 := s.ScanArtifacts(walk2.Artifacts, ScanOptions{})
	for _, f := range result2.Findings {
		if f.RuleID == "skill_install_autorun_directive" {
			t.Errorf("negative control fired without any anchor 2 (no bundled exec, no inline ref): %+v", f)
		}
	}
}

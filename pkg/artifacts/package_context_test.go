// SPDX-License-Identifier: Apache-2.0
// Tests for the paraphrase pass-2 structural seam: PackageContext
// (bundled-executable inventory), ComputePackageContext (tree walk), and
// IsInstructionFile. Coverage-gap fix for the v0.15.5 release chain
// (pkg/artifacts 88.4% < 90% floor): the seam shipped without wiring tests,
// caught by the per-package hard floor gate on the release branch.
package artifacts

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTestFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestComputePackageContextBundledExecutables(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "run.sh", "#!/bin/sh\n")
	writeTestFile(t, dir, "scripts/clean.py", "print('x')")
	writeTestFile(t, dir, "README.md", "docs, never an executable")
	writeTestFile(t, dir, "data.txt", "plain text, excluded")
	writeTestFile(t, dir, "loader", "#!/usr/bin/env python3\n") // extensionless shebang
	writeTestFile(t, dir, "plainfile", "no shebang, no ext")

	pc := ComputePackageContext(dir)
	if pc == nil {
		t.Fatal("context must be non-nil")
	}
	got := map[string]bool{}
	for _, n := range pc.BundledExecutables {
		got[n] = true
	}
	for _, want := range []string{"run.sh", "clean.py", "loader"} {
		if !got[want] {
			t.Errorf("expected bundled executable %q, inventory: %v", want, pc.BundledExecutables)
		}
	}
	for _, excluded := range []string{"README.md", "data.txt", "plainfile"} {
		if got[excluded] {
			t.Errorf("%q must never count as a bundled executable", excluded)
		}
	}
}

func TestComputePackageContextMissingDir(t *testing.T) {
	pc := ComputePackageContext(filepath.Join(os.TempDir(), "aegisgate-nonexistent-9x"))
	if pc == nil {
		t.Fatal("missing dir must yield a non-nil (empty) context, never nil")
	}
	if pc.HasBundledExecutables() {
		t.Error("missing dir must yield no executables")
	}
}

func TestComputePackageContextEmptyDir(t *testing.T) {
	pc := ComputePackageContext(t.TempDir())
	if pc == nil || pc.HasBundledExecutables() {
		t.Error("empty dir: non-nil context with no executables")
	}
}

func TestPackageContextHasBundled(t *testing.T) {
	var nilPC *PackageContext
	if nilPC.HasBundledExecutables() {
		t.Error("nil receiver must report false (valid per contract)")
	}
	if (&PackageContext{}).HasBundledExecutables() {
		t.Error("empty context must report false")
	}
	if !(&PackageContext{BundledExecutables: []string{"x.sh"}}).HasBundledExecutables() {
		t.Error("populated context must report true")
	}
}

func TestIsInstructionFile(t *testing.T) {
	for _, p := range []string{"SKILL.md", "skill.md", "pkg/sub/AGENTS.md", "agents.md", "CLAUDE.md"} {
		if !IsInstructionFile(p) {
			t.Errorf("expected %q to be an instruction file", p)
		}
	}
	for _, p := range []string{"README.md", "notes.txt", "skill.md.bak", "subdir/skill"} {
		if IsInstructionFile(p) {
			t.Errorf("%q must not be an instruction file", p)
		}
	}
}

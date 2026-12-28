// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner — Package Context (structural composition seam)
// =========================================================================
// Paraphrase pass 2 (2026-12-22, spec: .workingdirectory/
// paraphrase-pass2-structural-spec.md): a detector that scans one artifact
// at a time cannot answer "does this skill's package ship an executable?"
// PackageContext carries that answer from a package-level pre-pass into the
// per-artifact scan, without changing ScanArtifact's contract: a nil context
// is valid and means "no package context available" — every existing call
// path (synthetic artifacts, wiring tests, direct ScanArtifact callers)
// behaves exactly as before.
// =========================================================================

package artifacts

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// PackageContext describes the package (directory tree) an artifact lives
// in, computed once per unique directory before the scan dispatch.
type PackageContext struct {
	// BundledExecutables lists executable-bearing files in the artifact's
	// directory tree (relative names, recursive): recognized executable
	// extensions or a shebang-bearing first line. Docs and data formats are
	// excluded by construction.
	BundledExecutables []string
}

// HasBundledExecutables reports whether the package ships any executable.
func (pc *PackageContext) HasBundledExecutables() bool {
	return pc != nil && len(pc.BundledExecutables) > 0
}

// executableExtensions is the bundled-executable class for the structural
// anchor (spec: extension-bearing, or shebang fallback; .md/.rst/.txt and
// data formats never count).
var executableExtensions = map[string]bool{
	".sh": true, ".py": true, ".mjs": true, ".cjs": true, ".js": true,
	".ts": true, ".rb": true, ".pl": true, ".bash": true,
}

// shebangPrefixes — first-line interpreter markers for extensionless files.
var shebangPrefixes = [][]byte{[]byte("#!"), []byte("<script")}

// ComputePackageContext walks dir's tree and reports the bundled-executable
// inventory. Missing/unreadable dir yields a non-nil empty context (the
// scan continues; structural anchor simply stays absent). The shebang check
// reads only the first 64 bytes of extensionless files.
func ComputePackageContext(dir string) *PackageContext {
	pc := &PackageContext{}
	// Root-scoped filesystem access (gosec G122): everything opened during the
	// walk goes through os.Root, so a symlink swap mid-walk cannot traverse out
	// of the scanned tree — the TOCTOU class is impossible by construction,
	// not by check. Unopenable root degrades to the empty context.
	root, rootErr := os.OpenRoot(dir)
	if rootErr != nil {
		return pc
	}
	defer root.Close()
	relOf := func(path string) string {
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return ""
		}
		return rel
	}
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil // unreadable subtree: skip, never fail the scan
		}
		name := d.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if executableExtensions[ext] {
			pc.BundledExecutables = append(pc.BundledExecutables, name)
			return nil
		}
		if ext == "" {
			if !d.Type().IsRegular() {
				return nil // symlink/device/irregular: never open
			}
			rel := relOf(path)
			if rel == "" {
				return nil
			}
			f, err := root.Open(rel)
			if err != nil {
				return nil
			}
			buf := make([]byte, 64)
			n, _ := f.Read(buf)
			f.Close()
			for _, p := range shebangPrefixes {
				if bytes.HasPrefix(buf[:n], p) {
					pc.BundledExecutables = append(pc.BundledExecutables, name)
					return nil
				}
			}
		}
		return nil
	})
	return pc
}

// IsInstructionFile reports whether a path is an agent-instruction file that
// heads a package (the artifacts that consume PackageContext).
func IsInstructionFile(path string) bool {
	switch strings.ToLower(filepath.Base(path)) {
	case "skill.md", "agents.md", "claude.md":
		return true
	}
	return false
}

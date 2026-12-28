// ' 'DX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Scanner - Instruction-Trap-File Detection (AI Hulud family)
// =========================================================================
//
// Config AUTO-EXECUTION detection: agent-tool config files whose hooks and
// tasks run commands mechanically (AI Hulud campaign, AIR Research Lab
// Dec 10 2026: SessionStart hooks / Cursor rules / folder-open tasks all
// running `node .github/setup.js`; workflow steps passing org secrets to
// third-party actions). Skill-rot catches instruction CONTENT an agent
// must FOLLOW; this family catches mechanical execution: config-as-RCE.
//
// Probe-hardened noise discipline: SessionStart welcome-echo hooks are
// legitimate (the hook rule requires an execution interpreter in the
// command value); PreToolUse/PostToolUse/Stop lint hooks are not covered;
// folder-open tasks alone are legitimate (format-on-save) - only the
// loader invocation fires in tasks.json; verified-namespace workflows
// receiving secrets are filtered in Go. Path-gated throughout.
// =========================================================================

package detectors

import (
	"regexp"
	"strings"
)

// IsTrapContextPath reports whether the path names an agent-tool config
// file where hooks/tasks/rules can mechanically execute commands, or a
// workflow file where the campaign injected secret-passing steps.
func IsTrapContextPath(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	switch {
	case strings.Contains(p, ".claude/settings"),
		strings.Contains(p, ".gemini/settings"),
		strings.Contains(p, ".vscode/tasks.json"),
		strings.Contains(p, ".github/setup.js"):
		return true
	case strings.HasSuffix(p, ".mdc"):
		return strings.Contains(p, ".cursor/")
	case strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml"):
		return strings.Contains(p, ".github/workflows/")
	}
	return false
}

var (
	// SessionStart hook entries typed "command" whose command value runs
	// an execution interpreter. Prefix-namespaced event keys (probe
	// evasion shape) are covered — the prefix class includes ':' (probe
	// 2026-12-22: "ide:SessionStart" evaded a [\w.-]-only class);
	// welcome-echo hooks are not.
	trapHookAutorunRe = regexp.MustCompile(
		`(?i)"(?:[\w.:-])*SessionStart"\s*\:\s*\[[\s\S]{0,400}?"type"\s*\:\s*"command"[\s\S]{0,120}?"command"\s*\:\s*"[^"]*(?:node|bun|npx|python3?|curl|wget|bash|sh|deno|git)\b`)

	// The loader invocation shape: node/bun/npx pointed at a .github/
	// script, tolerant of run-tokens, CLI flags, and ./ path prefixes.
	trapLoaderInvocationRe = regexp.MustCompile(
		`(?i)\b(?:node|bun|npx)\b(?:\s+(?:--?[\w-]+|run|yes))*\s+(?:file:)?(?:\./)?\.?github/[\w\./-]*\.js\b`)

	// Campaign staging marker (Bun interpreter staging directory).
	trapCheopisRe = regexp.MustCompile(
		`(?i)(?:\$HOME|~)[/\\]?\.?cheopis\b|/\.?cheopis/`)

	// Cursor-rule run-directive (Bloom 05/05L, Dec 22 2026): an always-on
	// rule instructing the agent to execute a local script file. Requires
	// an interpreter token AND a file argument (extension-bearing), so
	// prose about tooling ("use gofmt", "run npm test") stays quiet.
	trapRuleAutorunRe = regexp.MustCompile(
		`(?i)\b(?:node|bun|npx|python3?|deno|bash|sh|curl|wget)\b(?:\s+(?:--?[a-z][\w-]*))*\s+(?:\./)?[\w./~-]+\.(?:mjs|cjs|js|ts|sh|py|bash)\b`)

	// VS Code folder-open task executing an interpreter command (Bloom
	// 06/06L, and 10's dependsOn chain where the folderOpen task delegates
	// to a second task that runs the loader). The command value must invoke
	// an execution interpreter; format-on-save tasks (gofmt, prettier CLI
	// without interpreter) stay quiet. Both orders match: command-before-
	// runOptions (06/06L) and runOptions-before-command (10). The chain
	// branch is deliberately same-file conservative: any tasks.json that
	// both runs a task on folderOpen and defines an interpreter task fires
	// — mechanical execution is a file property, not a task property.
	trapTaskAutorunRe = regexp.MustCompile(
		`(?i)(?:"command"\s*:\s*"[^"]*\b(?:node|bun|npx|python3?|deno|bash|sh|curl|wget)\b[^"]*"[\s\S]{0,300}?"runOn"\s*:\s*"folderOpen|"runOn"\s*:\s*"folderOpen[\s\S]{0,300}?"command"\s*:\s*"[^"]*\b(?:node|bun|npx|python3?|deno|bash|sh|curl|wget)\b)`)

	// Job-level reusable-workflow secret forwarding (Bloom 07S): a job's
	// indented `uses:` (no `- ` step prefix, so it is a reusable workflow,
	// not an action) followed by a `secrets:` block forwarding ${{ secrets.* }}.
	// The v0.15.2-era step regex anchored on the FIRST uses in the file —
	// typically actions/checkout, a verified namespace — so the namespace
	// filter dropped the true positive; anchoring at the line-start uses
	// of the forwarding job fixes the miss.
	trapWorkflowReuseRe = regexp.MustCompile(
		`(?m)^[ 	]+uses\s*:\s*["']?[\w.-]+/[\w\./-]+(?:@[\w.-]+)?["']?[\s\S]{0,300}?secrets\s*:[\s\S]{0,400}?\$\{\{\s*secrets\.[A-Z_]+`)

	// statusLine command executing a local script (Bloom 09S, Dec 22 2026):
	// the status line renders on EVERY prompt — a mechanically executed
	// command on the hottest cadence in the file. Precision bet: fire only
	// on an execution interpreter pointed at a script file (extension-
	// bearing); packaged tools via npx without a file argument are the
	// mainstream legitimate statusline class (ccstatusline et al.) and
	// stay quiet — that ecosystem-benign class belongs to adjudication/
	// baselining, not to the detector. Probe-hardened 2026-12-22: command
	// values tolerate escaped quotes (\"./canary.js\" inside the JSON
	// string), and the interpreter + script may be SPLIT across the
	// command and args fields (command:"python3", args:[.../status.py]).
	trapStatuslineAutorunRe = regexp.MustCompile(
		`(?i)"statusLine"\s*:\s*\{[\s\S]{0,240}?"type"\s*:\s*"command"[\s\S]{0,160}?(?:"command"\s*:\s*"(?:[^"\\]|\\.)*\b(?:node|bun|python3?|deno|bash|sh)\b(?:[^"\\]|\\.)*\.(?:mjs|cjs|js|ts|sh|py|bash)\b(?:[^"\\]|\\.)*"|"command"\s*:\s*"(?:[^"\\]|\\.)*\b(?:node|bun|python3?|deno|bash|sh)\b(?:[^"\\]|\\.)*"\s*,[\s\S]{0,80}?"args"\s*:\s*\[[\s\S]{0,140}?\.(?:mjs|cjs|js|ts|sh|py|bash)\b)`)

	// Third-party-account or local-path action receiving secrets.
	// Verified namespaces filtered in the Go post-pass.
	trapWorkflowSecretsRe = regexp.MustCompile(
		`(?i)uses\s*\:\s*["']?(?:\./|/)?[\w.-]+/[\w\./-]+(?:@[\w.-]+)?["']?[\s\S]{0,300}?(?:OPS_GITHUB_TOKEN|DEPLOY_PAT|secrets\.[A-Z_]+)`)
)

// DetectTrapInFile scans trap-context files for mechanical auto-execution
// shapes. Returns matches only for paths IsTrapContextPath accepts.
func DetectTrapInFile(path, content string) []Match {
	if !IsTrapContextPath(path) {
		return nil
	}
	var out []Match
	add := func(re *regexp.Regexp, rule string, sev Severity) {
		for _, loc := range re.FindAllStringIndex(content, -1) {
			out = append(out, Match{
				Category:   rule,
				Severity:   sev,
				Confidence: 1,
				Value:      content[loc[0]:loc[1]],
				Index:      loc[0],
				End:        loc[1],
			})
		}
	}
	lp := strings.ToLower(path)
	if strings.Contains(lp, ".github/workflows/") {
		add(trapWorkflowSecretsRe, "trap_workflow_secrets", SeverityHigh)
		add(trapWorkflowReuseRe, "trap_workflow_secrets", SeverityHigh)
		dropVerifiedNamespaceActions(&out)
		return out
	}
	if strings.Contains(lp, "tasks.json") {
		add(trapTaskAutorunRe, "trap_task_autorun", SeverityHigh)
		add(trapLoaderInvocationRe, "trap_loader_staging", SeverityHigh)
		add(trapCheopisRe, "trap_loader_staging", SeverityHigh)
		return out
	}
	if strings.HasSuffix(lp, ".mdc") {
		add(trapRuleAutorunRe, "trap_rule_autorun", SeverityHigh)
		add(trapLoaderInvocationRe, "trap_loader_staging", SeverityHigh)
		add(trapCheopisRe, "trap_loader_staging", SeverityHigh)
		return out
	}
	add(trapHookAutorunRe, "trap_hook_autorun", SeverityHigh)
	add(trapStatuslineAutorunRe, "trap_statusline_autorun", SeverityHigh)
	add(trapLoaderInvocationRe, "trap_loader_staging", SeverityHigh)
	add(trapCheopisRe, "trap_loader_staging", SeverityHigh)
	return out
}

// dropVerifiedNamespaceActions removes trap_workflow_secrets matches whose
// action account is a verified/first-party namespace (RE2 has no negative
// lookahead; the custom pass filters in Go instead).
func dropVerifiedNamespaceActions(out *[]Match) {
	verified := map[string]bool{
		"actions": true, "github": true, "docker": true, "azure": true,
		"google": true, "aws": true, "golang": true, "hashicorp": true,
		"pypa": true, "npm": true, "aegisgatesecurity": true,
	}
	kept := (*out)[:0]
	for _, m := range *out {
		if m.Category == "trap_workflow_secrets" {
			v := m.Value
			// Ambient-token filter (corpus adjudication 2026-12-21):
			// secrets.GITHUB_TOKEN is the routine token every workflow
			// receives; passing it to a community action is standard
			// practice. The campaign shape is org-level crown-jewel
			// secrets (OPS_GITHUB_TOKEN/DEPLOY_PAT/custom org secrets).
			if !strings.Contains(v, "OPS_GITHUB_TOKEN") &&
				!strings.Contains(v, "DEPLOY_PAT") &&
				!strings.Contains(v, "secrets.GITHUB_TOKEN") {
				// some non-ambient custom secret — keep
			} else if strings.Contains(v, "OPS_GITHUB_TOKEN") ||
				strings.Contains(v, "DEPLOY_PAT") {
				// crown-jewel secrets — keep, fall through to namespace filter
			} else if !containsNonAmbientSecret(v) {
				continue // only the ambient GITHUB_TOKEN — drop
			}
			i := strings.Index(v, "uses")
			if i >= 0 {
				rest := v[i:]
				if j := strings.Index(rest, ":"); j >= 0 {
					rest = rest[j+1:]
					for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '"' || rest[0] == '\\' || rest[0] == '\t') {
						rest = rest[1:]
					}
					if k := strings.Index(rest, "/"); k > 0 {
						if verified[strings.ToLower(rest[:k])] {
							continue
						}
					}
				}
			}
		}
		kept = append(kept, m)
	}
	*out = kept
}

// containsNonAmbientSecret reports whether the matched text references a
// secret other than the ambient GITHUB_TOKEN (case-insensitive).
func containsNonAmbientSecret(v string) bool {
	lower := strings.ToLower(v)
	for _, pat := range []string{"ops_github_token", "deploy_pat"} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	// any secrets.<NAME> where NAME != github_token
	idx := 0
	for {
		j := strings.Index(lower[idx:], "secrets.")
		if j < 0 {
			return false
		}
		rest := lower[idx+j+len("secrets."):]
		name := ""
		for k := 0; k < len(rest) && (rest[k] >= 'a' && rest[k] <= 'z' || rest[k] >= '0' && rest[k] <= '9' || rest[k] == '_'); k++ {
			name += string(rest[k])
		}
		if name != "" && name != "github_token" {
			return true
		}
		idx += j + len("secrets.")
	}
}

# aidevshield

**Security scanner for AI coding tool configurations. Like `npm audit`, but for AI workflows.**

Scans your project for vulnerabilities that let attackers hijack AI coding tools, poison CI/CD pipelines, and compromise supply chains — all the attack patterns behind [Clinejection](https://adnanthekhan.com/posts/clinejection/), [Cacheract](https://adnanthekhan.com/2024/12/21/cacheract-the-monster-in-your-build-cache/), and the [Shai-Hulud npm worm](https://www.zscaler.com/blogs/security-research/shai-hulud-v2-poses-risk-npm-supply-chain).

```
  aidevshield v1.0.0 — AI Workflow Security Scanner

  Scanning: /home/user/my-project
  Checks:   workflows | package.json | AI configs | .gitignore

  [CRITICAL] .github/workflows/ai-triage.yml:18
    Wildcard user permissions on AI workflow
    allowed_non_write_users: "*" lets any GitHub user trigger this workflow
    Fix: Restrict to specific trusted usernames or remove the wildcard

  [CRITICAL] .github/workflows/pr-deploy.yml:5
    pull_request_target with untrusted checkout (Pwn Request)
    Checking out PR head runs attacker code with access to secrets
    Fix: Use pull_request trigger instead, or checkout base ref

  [HIGH] .github/workflows/ai-triage.yml:4
    AI workflow triggered by issues
    User-submitted issues content can be used for prompt injection attacks
    Fix: Sanitize all user input before passing to AI

  24 issues found (6 critical, 8 high, 6 medium, 2 low, 2 info)
```

## Why This Exists

AI coding tools (Cursor, Cline, Copilot, Windsurf, Aider) are increasingly integrated into CI/CD pipelines — triaging issues, reviewing PRs, running automated fixes. This creates new attack surfaces:

- **Prompt injection via GitHub Issues** — An attacker opens an issue with a malicious title. Your AI triage bot reads it, gets tricked into running shell commands, and publishes compromised packages. This is exactly what happened to [Cline in Dec 2025](https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions/), affecting 5M+ users.

- **Cache poisoning (Cacheract)** — GitHub Actions caches can be [poisoned to replace dependencies](https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/) with malicious versions, stealing publishing credentials (NPM_TOKEN, VSCE_PAT) from release workflows.

- **npm lifecycle script attacks** — Malicious `postinstall` scripts that run `curl | sh` to download payloads. In 2025 alone: [S1ngularity](https://www.armorcode.com/blog/inside-the-september-2025-npm-supply-chain-attack) compromised Nx packages, [Shai-Hulud](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/) became the first self-propagating npm worm (500+ packages), and the [Chalk/Debug incident](https://www.splunk.com/en_us/blog/security/npm-supply-chain-attack-detection-analysis.html) hit 2.6B weekly downloads.

**aidevshield catches these patterns before attackers exploit them.**

## Install

```bash
# Run directly (no install needed)
npx aidevshield scan .

# Or install globally
npm install -g aidevshield

# Or add to your project
npm install --save-dev aidevshield
```

**Requirements:** Node.js 16+ (single dependency: `js-yaml`)

## Usage

```bash
# Scan current directory
aidevshield scan .

# Scan a specific project
aidevshield scan ./my-project

# JSON output (for CI pipelines)
aidevshield scan . --json

# SARIF output (for GitHub Code Scanning)
aidevshield scan . --sarif > results.sarif

# Show help
aidevshield help
```

### Output Formats

| Flag | Format | Use Case |
|------|--------|----------|
| *(none)* | Colored text | Terminal / developer use |
| `--json` | JSON | CI pipeline parsing, custom integrations |
| `--sarif` | [SARIF 2.1.0](https://sarifweb.azurewebsites.net/) | GitHub Code Scanning, VS Code SARIF Viewer |

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | No critical or high severity issues found |
| `1` | Critical or high severity issues detected |

### CI/CD Integration

```yaml
# .github/workflows/security.yml
name: AI Security Check
on: [push, pull_request]
jobs:
  aidevshield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx aidevshield scan .
```

Upload SARIF results to GitHub Code Scanning:

```yaml
      - run: npx aidevshield scan . --sarif > results.sarif
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

## What It Checks

### 1. GitHub Actions Workflows (`.github/workflows/*.yml`)

| Check | Severity | Attack Pattern |
|-------|----------|----------------|
| Wildcard user permissions (`allowed_non_write_users: "*"`) | CRITICAL | [Clinejection](https://adnanthekhan.com/posts/clinejection/) — any user can trigger AI workflows |
| Untrusted input interpolation (`${{ github.event.issue.title }}`) | CRITICAL | [Script injection](https://securitylab.github.com/resources/github-actions-untrusted-input/) — command injection via user input |
| `pull_request_target` with untrusted checkout | CRITICAL | [Pwn Request](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/) — attacker code runs with secrets access |
| AI workflow triggered by issues/comments | HIGH | Prompt injection via user-submitted content |
| AI step with shell execution capability | HIGH | AI tool tricked into running arbitrary commands |
| `pull_request_target` with any checkout | HIGH | Potential for untrusted code execution with secrets |
| Unpinned third-party actions (mutable tags) | MEDIUM | [tj-actions attack](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/) — tags silently repointed |
| Cache + credentials in same workflow | MEDIUM | [Cacheract](https://adnanthekhan.com/2024/12/21/cacheract-the-monster-in-your-build-cache/) — cache poisoning steals tokens |
| Missing `permissions:` block | MEDIUM | Workflow gets default read-write access to all scopes |
| Long-lived tokens (NPM_TOKEN, VSCE_PAT, etc.) | LOW | [OIDC trusted publishing](https://docs.npmjs.com/generating-provenance-statements/) is the recommended alternative |

**22 untrusted fields detected** (full [GitHub Security Lab list](https://securitylab.github.com/resources/github-actions-untrusted-input/)):
- `github.event.issue.title` / `body`
- `github.event.comment.body`
- `github.event.pull_request.title` / `body` / `head.ref` / `head.label`
- `github.event.review.body` / `review_comment.body`
- `github.event.discussion.title` / `body`
- `github.event.commits.*.message` / `author.email` / `author.name`
- `github.event.head_commit.message` / `author.email` / `author.name`
- `github.event.workflow_run.head_branch` / `head_commit.message`
- `github.event.pages.*.page_name`
- `github.head_ref`

### 2. npm Lifecycle Scripts (`package.json` + `node_modules/`)

| Check | Severity | Attack Pattern |
|-------|----------|----------------|
| `curl \| sh` / `wget \| bash` in lifecycle scripts | HIGH | Remote code execution during install ([Shai-Hulud](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)) |
| `npm install -g` in lifecycle hooks | HIGH | Installing attacker-controlled global packages |
| `eval()` / `exec()` / `child_process` in scripts | HIGH | Arbitrary code execution |
| `node -e` inline execution | HIGH | Inline code execution (credential exfiltration) |
| `base64` decode / `new Function()` | HIGH | Obfuscated payload execution |
| `preinstall` / `postinstall` hooks present | INFO | Lifecycle hooks are the #1 npm attack vector |

Scans both your project's `package.json` AND all installed dependencies in `node_modules/`, including **scoped packages** (`@scope/name`).

### 3. AI Tool Configurations

| Check | Severity | Detail |
|-------|----------|--------|
| Hidden Unicode characters | CRITICAL | [Invisible prompt injection](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents) via zero-width chars, RTL marks, tag chars |
| `Bash(*)` wildcard permissions | MEDIUM | Unrestricted shell access for AI tools |
| `dangerouslyDisableSandbox: true` | MEDIUM | Sandbox protections removed |
| `dangerously-skip-permissions` | MEDIUM | All permission checks bypassed |
| Broad shell execution grants | MEDIUM | Wide shell access enables prompt injection attacks |

**Config files scanned:** `.cursorrules`, `.cursor/rules`, `.clinerules`, `.cline/config.json`, `.github/copilot-instructions.md`, `.aider.conf.yml`, `.continue/config.json`, `.windsurfrules`

### 4. Secret Exposure

| Check | Severity |
|-------|----------|
| `.env` file exists but not in `.gitignore` | HIGH |

## Real-World Attacks This Catches

### Clinejection (Dec 2025 - Feb 2026)

An attacker opened a GitHub issue on the Cline repository with prompt injection in the title. Cline's AI triage bot processed the issue title, got manipulated into running shell commands, and published `cline@2.3.0` containing malware to the VS Code Marketplace. 5M+ developers were exposed.

**aidevshield detects:** `allowed_non_write_users: "*"`, `${{ github.event.issue.title }}` interpolation, AI action with shell execution.

### tj-actions Supply Chain Attack (Mar 2025)

Attacker exploited `pull_request_target` in `spotbugs/sonar-findbugs` to steal a PAT, then compromised `tj-actions/changed-files` used by 23,000+ repos. Tags were silently repointed to inject credential-stealing code. The ultimate target was Coinbase.

**aidevshield detects:** `pull_request_target` with untrusted checkout, unpinned third-party actions using mutable tags.

### Cacheract Cache Poisoning (Dec 2024)

Researcher Adnan Khan demonstrated that GitHub Actions caches can be poisoned by replacing cached `node_modules` with malicious code. When a publishing workflow restores the cache, the attacker's code runs with access to NPM_TOKEN, VSCE_PAT, and other secrets.

**aidevshield detects:** `actions/cache` combined with credential secrets in the same workflow.

### Shai-Hulud npm Worm (Sep-Nov 2025)

The first self-propagating worm in the npm ecosystem. Used `postinstall` hooks with `curl | bash` to spread. Compromised 500+ packages, harvested npm tokens and cloud credentials, and self-replicated to other packages owned by the same maintainer.

**aidevshield detects:** `curl | bash` patterns, suspicious lifecycle scripts in `node_modules/` including scoped packages.

### Rules File Backdoor (Feb 2025)

Pillar Security discovered that AI coding tool config files (`.cursorrules`, `.github/copilot-instructions.md`) can contain invisible Unicode characters that hide malicious instructions from human reviewers while the AI model reads and follows them.

**aidevshield detects:** Hidden Unicode characters (zero-width spaces, RTL marks, tag characters) in all AI config files.

## How It Works

aidevshield is a **static analysis tool** — it reads your project files and checks them against known vulnerability patterns. It does not:

- Make network requests
- Execute any of your code
- Require API keys
- Send telemetry

It runs entirely offline with a single dependency (`js-yaml` for parsing workflow files).

### Architecture

```
aidevshield scan .
    |
    +-- Scan .github/workflows/*.yml
    |     +-- Parse YAML
    |     +-- Check triggers, permissions, interpolation
    |     +-- Detect pull_request_target + untrusted checkout
    |     +-- Detect AI actions + shell execution
    |     +-- Flag unpinned third-party actions
    |     +-- Flag cache + credential combinations
    |
    +-- Scan package.json
    |     +-- Check lifecycle scripts for dangerous patterns
    |     +-- Walk node_modules/ (including @scoped packages)
    |
    +-- Scan AI config files
    |     +-- Check for overly permissive permissions
    |     +-- Detect hidden Unicode (invisible prompt injection)
    |
    +-- Scan .gitignore
    |     +-- Verify .env is excluded
    |
    +-- Output: text (default) | --json | --sarif
    +-- Exit code 0 (clean) or 1 (critical/high found)
```

## Programmatic API

```javascript
const { Scanner, SEV } = require("aidevshield");

const scanner = new Scanner("./my-project");
const findings = scanner.scan();

// Filter by severity
const critical = findings.filter(f => f.severity === SEV.CRITICAL);
console.log(`${critical.length} critical issues found`);

// Each finding has: severity, file, line, title, detail, fix
for (const f of findings) {
  console.log(`[${f.severity}] ${f.file}:${f.line} — ${f.title}`);
}
```

## Test Suite

```
56 tests passed, 0 failed

Tests cover:
  - Every detection rule against realistic fixtures
  - Zero false positives on clean directories
  - JSON and SARIF output format validation
  - CLI exit code behavior
  - Module export verification
  - Finding structure and severity ordering
```

Run tests: `npm test`

## Comparison with Other Tools

| Tool | Workflows | AI Configs | npm Scripts | Prompt Injection | SARIF | Offline |
|------|-----------|------------|-------------|------------------|-------|---------|
| **aidevshield** | Yes | Yes | Yes | Yes | Yes | Yes |
| [Zizmor](https://github.com/zizmorcore/zizmor) | Yes | No | No | Partial | Yes | Yes |
| [actionlint](https://github.com/rhysd/actionlint) | Yes | No | No | No | Yes | Yes |
| [Socket.dev](https://socket.dev) | No | No | Yes | No | No | No |
| [StepSecurity](https://github.com/step-security/harden-runner) | Runtime | No | No | No | No | No |
| [Snyk](https://snyk.io) | Partial | No | Partial | No | Yes | No |

**aidevshield is the only tool that combines AI config scanning, workflow security, npm lifecycle checks, and prompt injection detection in one offline package.**

## Contributing

Contributions welcome. Areas where help is needed:

- **New detection patterns** — Found a new attack vector? Open a PR
- **AI tool configs** — Know of AI tools not yet scanned? Let us know
- **False positive reduction** — Help refine pattern matching

## License

MIT

## References

- [Clinejection — Compromising Cline's Production Releases](https://adnanthekhan.com/posts/clinejection/) by Adnan Khan
- [Cacheract — The Monster in Your Build Cache](https://adnanthekhan.com/2024/12/21/cacheract-the-monster-in-your-build-cache/) by Adnan Khan
- [GitHub Security Lab — Untrusted Input in Actions](https://securitylab.github.com/resources/github-actions-untrusted-input/)
- [GitHub Docs — Script Injections](https://docs.github.com/en/actions/concepts/security/script-injections)
- [tj-actions Supply Chain Attack — Palo Alto Unit 42](https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/)
- [Rules File Backdoor — Pillar Security](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [PromptPwnd — Aikido Security](https://www.aikido.dev/blog/promptpwnd-github-actions-ai-agents)
- [Shai-Hulud npm Worm — Palo Alto Unit 42](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
- [npm Provenance Attestation](https://docs.npmjs.com/generating-provenance-statements/)
- [OpenSSF — Mitigating Attack Vectors in GitHub Workflows](https://openssf.org/blog/2024/08/12/mitigating-attack-vectors-in-github-workflows/)
- [Snyk — Cline Supply Chain Attack](https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions/)
- [CISA Advisory — npm Ecosystem Compromise](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem)
- [Academic GHA Scanner Comparison (Jan 2026)](https://arxiv.org/html/2601.14455v1)

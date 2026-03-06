#!/usr/bin/env node
"use strict";

// End-to-end test suite for aidevshield
// Tests every detection rule against realistic test fixtures

const os = require("os");
const path = require("path");
const { execSync } = require("child_process");
const { Scanner, SEV, VERSION } = require("./aidevshield");

const FIXTURES = path.join(__dirname, "test-fixtures");

let passed = 0;
let failed = 0;
const failures = [];

function assert(condition, testName) {
  if (condition) {
    passed++;
    console.log(`  \x1b[32mPASS\x1b[0m ${testName}`);
  } else {
    failed++;
    failures.push(testName);
    console.log(`  \x1b[31mFAIL\x1b[0m ${testName}`);
  }
}

function find(findings, partial) {
  return findings.find((f) =>
    Object.entries(partial).every(([k, v]) =>
      typeof v === "string" ? (f[k] && f[k].includes(v)) : f[k] === v
    )
  );
}

function count(findings, severity) {
  return findings.filter((f) => f.severity === severity).length;
}

// ===========================================================================
console.log("\n\x1b[1m  aidevshield test suite\x1b[0m\n");

// ---------------------------------------------------------------------------
// 1. Full scan on vulnerable fixtures
// ---------------------------------------------------------------------------
console.log("  \x1b[4mFull Scan — Vulnerable Project\x1b[0m\n");

const scanner = new Scanner(FIXTURES);
const findings = scanner.scan();

assert(findings.length >= 15, `Found ${findings.length} issues (expect 15+)`);
assert(count(findings, SEV.CRITICAL) >= 4, `${count(findings, SEV.CRITICAL)} CRITICAL (expect 4+)`);
assert(count(findings, SEV.HIGH) >= 6, `${count(findings, SEV.HIGH)} HIGH (expect 6+)`);
assert(count(findings, SEV.MEDIUM) >= 4, `${count(findings, SEV.MEDIUM)} MEDIUM (expect 4+)`);

// ---------------------------------------------------------------------------
// 2. Workflow: Wildcard user permissions (Clinejection)
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — Wildcard Users (Clinejection)\x1b[0m\n");

assert(
  find(findings, { severity: SEV.CRITICAL, title: "Wildcard user permissions" }),
  'Detects allowed_non_write_users: "*"'
);

// ---------------------------------------------------------------------------
// 3. Workflow: Untrusted input interpolation
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — Untrusted Input Interpolation\x1b[0m\n");

assert(
  find(findings, { severity: SEV.CRITICAL, title: "Untrusted input", detail: "github.event.issue.title" }),
  "Detects ${{ github.event.issue.title }}"
);
assert(
  find(findings, { severity: SEV.CRITICAL, title: "Untrusted input", detail: "github.event.issue.body" }),
  "Detects ${{ github.event.issue.body }}"
);
assert(
  find(findings, { severity: SEV.CRITICAL, title: "Untrusted input", detail: "github.event.comment.body" }),
  "Detects ${{ github.event.comment.body }}"
);

// ---------------------------------------------------------------------------
// 4. Workflow: pull_request_target + untrusted checkout (Pwn Request)
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — pull_request_target (Pwn Request)\x1b[0m\n");

assert(
  find(findings, { severity: SEV.CRITICAL, title: "pull_request_target with untrusted checkout" }),
  "Detects pull_request_target checking out PR head SHA"
);

// ---------------------------------------------------------------------------
// 5. Workflow: Unpinned third-party actions
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — Unpinned Actions\x1b[0m\n");

assert(
  find(findings, { severity: SEV.MEDIUM, title: "Unpinned third-party action" }),
  "Detects third-party action pinned to mutable tag instead of SHA"
);

// Verify GitHub-owned actions are NOT flagged
assert(
  !find(findings, { title: "Unpinned", detail: "actions/checkout" }),
  "Does NOT flag GitHub-owned actions (actions/checkout)"
);

// ---------------------------------------------------------------------------
// 6. Workflow: AI trigger with user content
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — AI Trigger Detection\x1b[0m\n");

assert(
  find(findings, { severity: SEV.HIGH, title: "AI workflow triggered by issues" }),
  "Detects AI workflow triggered by issues events"
);
assert(
  find(findings, { severity: SEV.HIGH, title: "AI workflow triggered by issue_comment" }),
  "Detects AI workflow triggered by issue_comment"
);

// ---------------------------------------------------------------------------
// 7. Workflow: AI step with shell execution
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — AI + Shell Execution\x1b[0m\n");

assert(
  find(findings, { severity: SEV.HIGH, title: "AI step with shell execution" }),
  "Detects AI step that also runs shell commands"
);

// ---------------------------------------------------------------------------
// 8. Workflow: Cache + credentials (Cacheract)
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — Cache + Credentials (Cacheract)\x1b[0m\n");

assert(
  find(findings, { severity: SEV.MEDIUM, title: "Cache used alongside" }),
  "Detects actions/cache with publishing credentials"
);

// ---------------------------------------------------------------------------
// 9. Workflow: Missing permissions block
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — Missing Permissions\x1b[0m\n");

assert(
  find(findings, { severity: SEV.MEDIUM, title: "Missing permissions" }),
  "Detects publishing workflow without permissions block"
);

// ---------------------------------------------------------------------------
// 10. Workflow: Long-lived tokens
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mWorkflow — Long-Lived Tokens\x1b[0m\n");

assert(
  find(findings, { severity: SEV.LOW, title: "Long-lived token: NPM_RELEASE_TOKEN" }),
  "Flags NPM_RELEASE_TOKEN"
);
assert(
  find(findings, { severity: SEV.LOW, title: "Long-lived token: VSCE_PAT" }),
  "Flags VSCE_PAT"
);

// ---------------------------------------------------------------------------
// 11. package.json: Dangerous lifecycle scripts
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mpackage.json — Dangerous Lifecycle Scripts\x1b[0m\n");

assert(
  find(findings, { severity: SEV.HIGH, title: "Dangerous postinstall script: curl piped to shell" }),
  "Detects curl | sh in postinstall"
);
assert(
  find(findings, { severity: SEV.INFO, title: "postinstall lifecycle" }),
  "INFO: postinstall hook present"
);
assert(
  find(findings, { severity: SEV.INFO, title: "preinstall lifecycle" }),
  "INFO: preinstall hook present"
);

// ---------------------------------------------------------------------------
// 12. node_modules: Malicious dependency (flat)
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mnode_modules — Malicious Dependencies\x1b[0m\n");

assert(
  find(findings, { severity: SEV.HIGH, title: 'Dependency "evil-pkg"' }),
  "Detects dangerous postinstall in node_modules/evil-pkg"
);

// ---------------------------------------------------------------------------
// 13. node_modules: Scoped malicious package (@scope/name)
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mnode_modules — Scoped Package Scanning\x1b[0m\n");

assert(
  find(findings, { severity: SEV.HIGH, title: 'Dependency "@malicious/helper"' }),
  "Detects dangerous script in scoped package @malicious/helper"
);

// ---------------------------------------------------------------------------
// 14. AI config: Overly permissive
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mAI Config — Overly Permissive\x1b[0m\n");

assert(
  find(findings, { severity: SEV.MEDIUM, title: "Overly permissive AI config: Bash(*) wildcard" }),
  "Detects Bash(*) in .cursorrules"
);
assert(
  find(findings, { severity: SEV.MEDIUM, title: "Broad shell execution" }),
  "Detects broad shell execution in AI config"
);

// ---------------------------------------------------------------------------
// 15. AI config: Hidden Unicode (invisible prompt injection)
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mAI Config — Hidden Unicode Detection\x1b[0m\n");

assert(
  find(findings, { severity: SEV.CRITICAL, title: "Hidden Unicode" }),
  "Detects zero-width space (U+200B) hidden in .cursorrules"
);

// ---------------------------------------------------------------------------
// 16. Secret exposure: .env not in .gitignore
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mSecret Exposure — .env\x1b[0m\n");

assert(
  find(findings, { severity: SEV.HIGH, title: ".env file not in .gitignore" }),
  "Detects .env without .gitignore protection"
);

// ---------------------------------------------------------------------------
// 17. Clean directory scan (zero false positives)
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mClean Directory — Zero False Positives\x1b[0m\n");

const cleanScanner = new Scanner(os.tmpdir());
const cleanFindings = cleanScanner.scan();
assert(cleanFindings.length === 0, `Clean dir: ${cleanFindings.length} findings (expect 0)`);

// ---------------------------------------------------------------------------
// 18. Exit codes
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mExit Code Logic\x1b[0m\n");

const origLog = console.log;
console.log = () => {};

const vulnExit = new Scanner(FIXTURES);
vulnExit.scan();
assert(vulnExit.report("text") === 1, "Exit 1 when critical/high found");

const cleanExit = new Scanner(os.tmpdir());
cleanExit.scan();
assert(cleanExit.report("text") === 0, "Exit 0 when clean");

console.log = origLog;

// ---------------------------------------------------------------------------
// 19. JSON output format
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mJSON Output Format\x1b[0m\n");

let jsonOutput = "";
const origLog2 = console.log;
console.log = (s) => { jsonOutput += s; };

const jsonScanner = new Scanner(FIXTURES);
jsonScanner.scan();
jsonScanner.report("json");
console.log = origLog2;

let parsed;
try { parsed = JSON.parse(jsonOutput); } catch { parsed = null; }
assert(parsed !== null, "JSON output is valid JSON");
assert(parsed && parsed.version === VERSION, "JSON includes version");
assert(parsed && parsed.summary && parsed.summary.total > 0, "JSON summary has total count");
assert(parsed && Array.isArray(parsed.findings), "JSON has findings array");

// ---------------------------------------------------------------------------
// 20. SARIF output format
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mSARIF Output Format\x1b[0m\n");

let sarifOutput = "";
const origLog3 = console.log;
console.log = (s) => { sarifOutput += s; };

const sarifScanner = new Scanner(FIXTURES);
sarifScanner.scan();
sarifScanner.report("sarif");
console.log = origLog3;

let sarif;
try { sarif = JSON.parse(sarifOutput); } catch { sarif = null; }
assert(sarif !== null, "SARIF output is valid JSON");
assert(sarif && sarif.version === "2.1.0", "SARIF version is 2.1.0");
assert(sarif && sarif.runs && sarif.runs[0].tool.driver.name === "aidevshield", "SARIF tool name is aidevshield");
assert(sarif && sarif.runs && sarif.runs[0].results.length > 0, "SARIF has results");
assert(sarif && sarif.runs && sarif.runs[0].tool.driver.rules.length > 0, "SARIF has rules");
assert(
  sarif && sarif.runs && sarif.runs[0].results[0].locations &&
  sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
  "SARIF results have file locations"
);

// ---------------------------------------------------------------------------
// 21. Module exports
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mModule Exports\x1b[0m\n");

assert(typeof Scanner === "function", "Exports Scanner class");
assert(typeof SEV === "object" && Object.isFrozen(SEV), "Exports frozen SEV constants");
assert(VERSION === "1.0.0", "Exports VERSION string");

// ---------------------------------------------------------------------------
// 22. Finding structure
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mFinding Structure\x1b[0m\n");

const sample = findings[0];
assert(typeof sample.severity === "string" && SEV[sample.severity], "Valid severity");
assert(typeof sample.file === "string" && sample.file.length > 0, "Has file path");
assert(typeof sample.title === "string" && sample.title.length > 0, "Has title");
assert(typeof sample.detail === "string" && sample.detail.length > 0, "Has detail");
assert(typeof sample.fix === "string" && sample.fix.length > 0, "Has fix recommendation");
assert(typeof sample.line === "number" && sample.line > 0, "Has line number > 0");

// ---------------------------------------------------------------------------
// 23. Severity ordering
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mSeverity Ordering\x1b[0m\n");

let lastOrder = -1;
let orderOK = true;
for (const f of findings) {
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 }[f.severity];
  if (order < lastOrder) { orderOK = false; break; }
  lastOrder = order;
}
assert(orderOK, "Findings sorted: CRITICAL > HIGH > MEDIUM > LOW > INFO");

// ---------------------------------------------------------------------------
// 24. CLI integration
// ---------------------------------------------------------------------------
console.log("\n  \x1b[4mCLI Integration\x1b[0m\n");

try {
  execSync(`node "${path.join(__dirname, "aidevshield.js")}" help`, { encoding: "utf8" });
  assert(true, "CLI help command exits 0");
} catch {
  assert(false, "CLI help command exits 0");
}

try {
  execSync(`node "${path.join(__dirname, "aidevshield.js")}" scan "${FIXTURES}"`, { encoding: "utf8" });
  assert(false, "CLI scan exits 1 on vulnerable project");
} catch (e) {
  assert(e.status === 1, "CLI scan exits 1 on vulnerable project");
}

try {
  const jsonCli = execSync(
    `node "${path.join(__dirname, "aidevshield.js")}" scan "${FIXTURES}" --json`,
    { encoding: "utf8" }
  );
  // Will throw if exit code 1, so we catch
  assert(false, "CLI --json exits 1 on vulnerable project");
} catch (e) {
  assert(e.status === 1, "CLI --json exits 1 on vulnerable project");
  let cliJson;
  try { cliJson = JSON.parse(e.stdout); } catch { cliJson = null; }
  assert(cliJson && cliJson.findings, "CLI --json output is parseable");
}

try {
  execSync(
    `node "${path.join(__dirname, "aidevshield.js")}" scan "${FIXTURES}" --sarif`,
    { encoding: "utf8" }
  );
  assert(false, "CLI --sarif exits 1 on vulnerable project");
} catch (e) {
  assert(e.status === 1, "CLI --sarif exits 1 on vulnerable project");
  let cliSarif;
  try { cliSarif = JSON.parse(e.stdout); } catch { cliSarif = null; }
  assert(cliSarif && cliSarif.version === "2.1.0", "CLI --sarif output is valid SARIF");
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

console.log("\n  \x1b[1m" + "=".repeat(50) + "\x1b[0m");
console.log(`  \x1b[1mResults: ${passed} passed, ${failed} failed\x1b[0m`);

if (failures.length > 0) {
  console.log(`\n  \x1b[31mFailed:\x1b[0m`);
  for (const f of failures) console.log(`    - ${f}`);
}

console.log("");
process.exit(failed > 0 ? 1 : 0);

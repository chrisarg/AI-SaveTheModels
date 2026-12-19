# Workflow: Security Remediation & Negative/Exploit Verification (Pass 2)

Open a fresh session on a clean git branch. You are executing the follow-up remediation and verification pass for a completed security audit.
When invoked by an orchestrator, read these inputs from `.agent/project-context.md` and the orchestrator's triage payload rather than editing this file.

- **Audit Artifact:** `SECURITY_AUDIT.md`
- **Target Findings to Fix (`APPROVE`):** `[paste approved finding IDs, e.g., SEC-01, SEC-03, or "ALL"]`
- **Deferred / Accepted Risks (Optional):** `[e.g., SEC-05: ACCEPTED — single-user CLI; SEC-07: DEFERRED — tracked for v2]`
- **Minimum Perl Version:** `[inherit from SECURITY_AUDIT.md or specify explicitly]`
- **Test Persistence Mode:** `[default: PERSISTENT (t/security/ + xt/security/) for CRITICAL/HIGH | EPHEMERAL for LOW/exploratory]`

---

## Phase 0: Pre-Flight Baseline & Governance
0. **Triage & Input Validation:** Confirm `SECURITY_AUDIT.md` exists, every ID in `APPROVE` / `DEFER` / `ACCEPT RISK` matches a real `SEC-XX` row in its summary table with no ID listed in multiple dispositions, `Minimum Perl Version` matches `5.<minor>`, and `Test Persistence Mode` is strictly `PERSISTENT` or `EPHEMERAL`; if any check fails, report the mismatch and **STOP** without modifying files.
1. **Clean Workspace & Baseline Tests:**
   - Verify `git status` is clean (or confirm we are working on a dedicated remediation branch; pause and ask if uncommitted changes exist).
   - Run the existing test suite (`prove -lr t/`, if `t/` exists) and record the baseline result before making any edits.
2. **Risk-Acceptance Ledger Update:**
   - Record every finding marked `DEFER` or `ACCEPT RISK` in the `## Deferred & Accepted Risks` table at the bottom of `SECURITY_AUDIT.md` (populating `ID | Disposition | Rationale | Compensating Controls | Review Trigger`).
3. **Dependency Decision Rule:**
   - Default to Perl core modules and already-declared pure-Perl dependencies compatible with the declared **Minimum Perl Version**.
   - **Never** hand-roll fragile security primitives (custom YAML parsers, custom TLS verification wrappers, ad-hoc Windows shell-escaping engines) when a vetted pure-Perl CPAN module is demonstrably safer; pause and request explicit approval before adding any new dependency.

---

## Phase 1: Surgical Remediation (Zero Formatting Edits)

1. **Minimal, Idiomatic Fixes:**
   - Implement surgical fixes for each approved finding (`SEC-XX`), strictly adhering to the declared **Minimum Perl Version** (e.g., only use `<<>>` if `>= 5.22`; always set `verify_SSL => 1` on `HTTP::Tiny`; use `system { $cmd[0] } @cmd`; use `:encoding(UTF-8)` at trust boundaries; `local ($!, $?, $@, $^E)` in `END`, `DESTROY`, and `%SIG` handlers).
2. **Smart Containment & Usability Guardrails:**
   - Resolve **user-configured root directories** once with `Cwd::realpath` (preserving legitimate user symlinks to external drives/mounts), while enforcing strict root containment and atomic `sysopen` (`O_NOFOLLOW | O_CREAT | O_EXCL`, where supported) on **untrusted subpaths, `.part`/staging files, cache targets, and lockfiles**, with explicit Windows path guards (UNC, drive-relative, reserved device names, NTFS ADS).
   - Every restrictive default or blocked action (`127.0.0.1` bind, HTTPS-only, rejected path/symlink) must emit a clear, plain-English diagnostic explaining *what* was blocked, *why*, and which opt-in flag overrides it (where appropriate).
3. **Strict Formatting & Documentation Boundaries:**
   - **ZERO Formatting Edits:** Do **NOT** run `perltidy` or reformat untouched code during Pass 2. Keep `git diff` strictly surgical so every security change is auditable in isolation. Formatting belongs in a separate commit or during the Documentation `SYNC` pass.
   - **Inline Defensive Comments Only:** Place concise PBP defensive comments directly above non-obvious security guards using the exact tag format:
     `# Security invariant (SEC-XX): <concise explanation of why this guard exists>`
   - **Do NOT Edit POD, `--help`, or `README.md` Directly:** Record all changed CLI flags, defaults, error diagnostics, and security invariants in the `DOC_SYNC_NOTES` handoff block in Phase 3 so the Documentation `SYNC` workflow updates user docs with full `podchecker` and `GetOptions` flag-parity verification.
4. **Pre-Test Static Checks (Trusted Local Codebase Only):**
   - Run `perl -cw` on modified files (remember: `perl -cw` executes `BEGIN`/`use` blocks; run only on trusted local code) and resolve all warnings.
    - If `perlcritic` is installed, run security-relevant policies against modified files (including `TestingAndDebugging::RequireUseStrict`, `TestingAndDebugging::ProhibitNoStrict`, `InputOutput::ProhibitTwoArgOpen`, `BuiltinFunctions::ProhibitStringyEval`, `InputOutput::ProhibitBacktickOperators`, `InputOutput::RequireBriefOpen`, and `ErrorHandling::RequireCheckingReturnValueOfEval`). If `perlcritic` is unavailable, log a brief warning and proceed.

---

## Phase 2: Hermetic Negative & Exploit-Prevention Verification

Write automated, self-contained verification tests that **prove** each vulnerability is blocked without relying on live networks or touching real user/workspace files.

### Test Placement & Persistence Policy
- **`t/security/` (Always run by `prove -lr t/` and CPAN Testers):** Place all **pure-Perl, offline, cross-platform** negative unit tests here (path validation, Windows path/device/ADS rejection, NUL-byte rejection, parser/deserialization breakout, argument sanitization, ANSI stripping, smart root containment). Zero external binaries (`curl`, `git`, `cmake`), zero network sockets, and zero Unix-only assumptions.
- **`xt/security/` (Author & CI Integration Harnesses):** Place heavier integration harnesses here—loopback HTTP/HTTPS mock servers, `PATH` binary-stub harnesses (`invocations.jsonl`), concurrency/IPC/signal stress tests, and `perlcritic` security checks. Skip gracefully (`plan skip_all`) if optional author-only modules (e.g., `IO::Socket::SSL`) are absent.
- **`PERSISTENT` vs. `EPHEMERAL`:** Default to `PERSISTENT` (`t/security/` and/or `xt/security/`) for all `CRITICAL` and `HIGH` findings. Use `EPHEMERAL` only for `LOW` or exploratory checks when explicitly selected.

### Isolation & Safety Rules
- **Safe Sandboxing:** Create every per-run test sandbox via `File::Temp::tempdir(CLEANUP => 1)` (`0700` permissions). **Never** construct predictable paths in world-writable directories (such as `/tmp/sec_verify_<pid>`).
- **Synthetic Victims Only:** Never point exploit payloads at real user directories; create synthetic victim files (`$tmp/victim/important.txt`) inside the sandbox and assert they remain byte-for-byte untouched.
- **No Live External APIs:** Intercept external commands in `xt/security/` via `$tmp/bin` stubs prepended to `PATH` (recording `argv`, env/config, URLs, and headers to `$tmp/invocations.jsonl`) or bind a local `127.0.0.1` loopback mock server.

### Required Test Categories (Map to Every Approved Finding)
1. **Path Traversal, Symlink Traps & Smart Containment:**
   - In `t/security/`: Feed malicious paths (`../../pwned.txt`, `/etc/passwd`, `org/..`, embedded `\0`, Windows `C:\evil`, `C:relative`, `\\server\share`, `CON`/`NUL`, `file.txt:stream`) into path validators and assert rejection + zero escape writes on **all** OSes.
   - Pre-create symlinks at lockfiles, `.part`/staging files, output targets, and config files pointing to `$tmp/victim/important.txt`; assert refusal, atomic `O_NOFOLLOW`/`O_EXCL` protection (where OS-supported), and byte-for-byte victim preservation.
   - **Positive Usability Check:** Assert that a legitimately symlinked user-configured root directory (when permitted by the threat model) resolves cleanly and succeeds.
2. **Injection, Deserialization & Parser Breakout:**
   - Feed embedded newlines, quotes, backslashes, template/regex metacharacters, duplicate top-level keys, and blessed-object YAML/Storable payloads; assert safe rejection or clean escaping with zero code execution or injected keys.
   - Pre-seed tampered on-disk state/cache files with malicious keys/values and assert downstream handling rejects or sanitizes them safely.
3. **Secret Leakage & Transport Enforcement:**
   - Set a canary secret (e.g., `TOKEN=secret_canary_12345`) and assert it **never** appears in `invocations.jsonl` (`argv`), `stderr`/`die` exception text, debug logs, or world-readable temp/state files (assert `0600` modes where applicable).
   - Assert downgraded or forbidden URL schemes (`http://`, `file://`) are rejected.
   - For network/TLS/secret findings, include an `xt/security/` loopback mock server test proving (a) self-signed/mismatched TLS certificates fail verification (`verify_SSL => 1`) and (b) `Authorization`/secret headers are stripped on `302` cross-origin redirects.
4. **Command Execution & Argument Splitting:**
   - Test leading-`-` option injection (`--upload-pack=...`, `-e ...`) and single-element `system(@cmd)` shell-metacharacter inputs; verify `--` terminators, allowlists, or `system { $cmd[0] } @cmd` block shell execution.
   - In `xt/security/`: Use an `argv`-dumping stub (JSON output) to verify exact tokenized arguments: quoted values unquoted cleanly, paths with spaces preserved as a single token, optional flags not misconsumed as positional args, and safe defaults (`127.0.0.1` bind + port bounds validation).
5. **IPC, Concurrency, Signals & Terminal Hygiene:**
   - Test forged/newline-injected worker IPC records (assert cross-file forgery is ignored), duplicate queued targets (assert deduplication), and `$!`/`$?`/`$@` preservation across cleanup/signal handlers.
   - Feed ANSI escape sequences (`\x1b[31m...`) in untrusted strings and assert stdout/stderr contains zero raw escape bytes.
6. **Positive Regression & Windows Portability Check:**
   - Verify normal end-to-end happy paths (valid downloads/checksums, valid config parsing, legitimate flag forwarding) pass with exit code `0`.
   - If executing the test run on POSIX only while Windows is in the Target OS Matrix, explicitly audit and report Windows portability for every touched code path (`CreateProcess`/`.cmd` quoting, `File::Spec` volume handling, `O_NOFOLLOW` fallback, and Strawberry Perl `system(1, ...)`/process semantics).
7. **Core Perl Runtime & Context Traps (`t/security/`):**
   - Feed `NaN`, `Inf`, and `-Inf` into numeric validators/bounds checks; feed non-ASCII Unicode digits (e.g., `"\x{0661}"`) into regex validators (assert `/a` rejection); test multi-value list-context inputs against hash constructors (assert `scalar(...)` prevents key smuggling).
   - Test spaces/metacharacters in directory paths against file-globbing code (verifying `File::Glob::bsd_glob` or `opendir`), malformed `printf`/`unpack` user inputs, atomic `0600` secret file creation, and redacted secret handling across `die`/stack traces.
8. **Active Domain Profile Verification (Map to Turn 2 `Domain Profiles`):**
   - **`XS_FFI`:** In `t/security/`, pass embedded `\0` scalars, UTF-8-flagged strings, `2**63-1`/`-1` integer edges, and zero/oversized lengths into XS/FFI entry points. In `xt/security/`, add an optional ASan/UBSan (`-fsanitize=address,undefined`) or Valgrind harness when available in CI.
   - **`DBI_SQL`:** In `t/security/`, use in-memory `DBD::SQLite` (`:memory:`) to verify SQLi payloads, disallowed `ORDER BY` identifiers, and nested ORM hashref operators (`{ '!=' => undef }`) are rejected. In `xt/security/`, add a `fork()` worker isolation test verifying `AutoInactiveDestroy`.
   - **`WEB_PSGI`:** In `t/security/`, use `Plack::Test` or `Test::Mojo` offline to assert `HttpOnly`/`Secure`/`SameSite` cookie flags, XSS auto-escaping, CSRF rejection, and CRLF header refusal. In `xt/security/`, add a loopback SSRF redirector test (`302` to `127.0.0.1` / `::ffff:127.0.0.1`) asserting egress block.
   - **`PARSERS_MSG`:** In `t/security/`, feed XXE external-entity payloads (`file:///etc/passwd`), email `\r\nBcc:` headers, leading-`-` sender addresses, and CSV formula prefixes (`=CMD|...`) and assert safe rejection or neutralization.
   - **`INFRA_SSH`:** In `t/security/`, test remote command builders with shell metacharacters (`; id`, `$(id)`) and assert `StrictHostKeyChecking=no` is refused by default. In `xt/security/`, use a mock `ssh` `PATH` stub to verify `ControlPath` `0700` permissions and exact remote `argv`.
   - **`CPAN_SUPPLY`:** In `t/security/`, verify build/download helpers reject unpinned or checksum-mismatched artifacts. In `xt/security/`, add an author-only `CPAN::Audit` (`cpan-audit`) advisory check that skips gracefully if uninstalled.
---

## Phase 3: Diff Re-Audit, Traceability & Documentation Handoff

1. **Post-Fix `git diff` Self-Audit:** Inspect the complete `git diff` to confirm:
   - Zero unrelated formatting churn (`perltidy` was NOT run).
   - Zero clobbered `$!`, `$?`, `$@`, or `$^E` values.
   - Full compatibility with the declared **Minimum Perl Version**.
   - Every non-obvious security guard carries a `# Security invariant (SEC-XX):` comment.
2. **Full Regression Run:** Execute `prove -lr t/` (and `prove -lr xt/security/` when applicable) and report exact pass/skip/fail counts.
3. **Traceability Report:**

| Finding ID | Fix Summary (File:Line) | Test Location & Case (`t/security/` or `xt/security/`) | Result |
|------------|-------------------------|--------------------------------------------------------|--------|
| SEC-01 | ... | `t/security/01_paths.t` (`../../pwned.txt`, `C:rel`, `CON`, symlink trap) | PASS |

4. **`DOC_SYNC_NOTES` Handoff Artifact (For Documentation Workflow `SYNC` Mode):**
   Write the Markdown block below to `.agent/handoff/DOC_SYNC_NOTES.md` (creating `.agent/handoff/` if needed) **and** echo it concisely in your final reply:

```markdown
### DOC_SYNC_NOTES (From Security Remediation Pass 2)
- **Modified Source Files:** [list files]
- **Changed Defaults / Hardening Behavior:** [e.g., `SEC-02`: server bind default changed from `0.0.0.0` to `127.0.0.1`; override via `--bind`]
- **Added / Changed CLI Flags (`GetOptions`):** [list exact flags and defaults]
- **New Actionable Error Diagnostics:** [list user-facing failure messages and recovery hints]
- **Added `# Security invariant (SEC-XX):` Comments (Preserve):** [list file:subroutine pairs]
- **Dependency / Perl Floor Notes:** [any updated requirements or `SECURITY_AUDIT.md` ledger entries]
```

5. **Final Confirmation:** Confirm `SECURITY_AUDIT.md` (`## Deferred & Accepted Risks`) is up to date, all ephemeral sandbox directories were cleaned up, and list every added or modified file.

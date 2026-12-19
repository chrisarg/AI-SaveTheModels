Documentation workflow for agents and chats
Comments:

The following Markdown can be pasted as a prompt and/or used to develop a workflow using custom agents.
See the SaveTheModels markdown for a concrete example of how this project-specific prompt is structured.

## Unified Lifecycle (Working Alongside Security Audits)

When combining security hardening with PBP documentation on a Perl codebase, follow this sequence so security patches, formatting diffs, and user documentation stay clean and conflict-free:

1. **Security Audit (Read-Only):** Run `Workflow Adversarial Security.md` (Turn 1 + Turn 2) in a fresh session to generate `SECURITY_AUDIT.md`.
2. **Human Triage:** Decide which findings (`SEC-XX`) to `APPROVE`, `DEFER`, or `ACCEPT RISK`.
3. **Surgical Security Remediation:** Run `Workflow Security Remediation.md` in a fresh session on a clean branch. Pass 2 fixes code, adds inline `# Security invariant (SEC-XX):` defensive comments, writes persistent tests (`t/security/` and `xt/security/`), updates `## Deferred & Accepted Risks` in `SECURITY_AUDIT.md`, and outputs `DOC_SYNC_NOTES`—with **zero formatting (`perltidy`) edits** and **no direct POD/`--help`/`README.md` edits**.
4. **Optional Dedicated Formatting Commit:** If formatting drift exists, run `perltidy -b` (and delete `.bak` backups) in its own commit so security diffs remain cleanly auditable.
5. **Documentation `SYNC` (or `INSERT`):** Run the Documentation Workflow below in a fresh session, supplying `DOC_SYNC_NOTES` in Turn 2 to synchronize POD, CLI `--help`/usage text, `README.md`, and PBP technical comments.
6. **Final `VERIFY`:** Run read-only validation (`perl -cw`, `podchecker -warnings`, `perldoc -T`, POD-vs-`GetOptions` parity, and `prove -lr t/`).

---

## Documentation Workflow for Agents and Chats

Open a fresh session (in the project's root directory if using a coding agent) so the full context window is dedicated to reading, documenting, and validating your Perl scripts or modules cleanly.

1. **Turn 1 — Generic Master Prompt:** Paste the reusable *Perl Best Practices (Chapter 7) Documentation* prompt. It establishes the documentation standard (end-of-file user POD plus all 5 technical documentation layers), defines the 5 lifecycle modes (`INSERT`, `AUDIT`, `REWRITE`, `SYNC`, `VERIFY`), enforces zero runtime behavior changes, and instructs the agent to wait for project-specific context before modifying any files.

2. **Turn 2 — Project-Specific Context Prompt:** Paste a tailored prompt listing the target Perl file(s), reference documentation (e.g., `README.md`, config schemas, `LICENSE`/`NOTICE`), chosen workflow mode, and any domain-, OS-, concurrency-, or security-specific invariants that deserve defensive, discursive, or elucidating comments.
   - **Post-Security Handoff:** When running after Security Remediation Pass 2, paste the `DOC_SYNC_NOTES` block (and optionally reference `SECURITY_AUDIT.md`) into Turn 2 and select `SYNC` mode so POD, `--help`, and `README.md` are updated authoritatively.

3. **Review Phase 1 Plan (Read-Only):** The agent inspects the target file(s) and presents a concrete documentation outline (subroutine/method inventory, planned `=for`/`=cut` discursive blocks, defensive/elucidating targets, preserved `# Security invariant (SEC-XX):` comments, and POD section structure) for your approval before editing anything.

4. **Pilot → Full Rollout → Automated Verification:**
   - When documenting multiple files, start with the smallest script or module first as a pilot to confirm the comment style and `perltidy` formatting match your preferences, then roll out across the remaining files.
   - **Formatting Commit Hygiene:** Run `perltidy -b` (removing `.bak` backups) as part of documentation rollout or in a dedicated formatting commit—never mixed into functional or security remediation diffs.
   - **Validation Gate:** Validate every modified file with `perl -cw`, `podchecker -warnings`, `perldoc -T`, a POD-vs-`GetOptions` flag-parity check (for CLI scripts), and `prove -lr t/` (when tests exist).
   - **`perl -cw` Trust Caveat:** In Perl, `perl -cw` executes all `BEGIN`, `CHECK`, `UNITCHECK`, and `use` blocks at compile time. Run `perl -cw` only on trusted local project codebases—never directly on unaudited third-party modules outside an isolated sandbox.

### Lifecycle Modes

> **Mode & Trust Guard (Fail-Closed):** Accept only exact case-sensitive lifecycle modes (`INSERT`, `AUDIT`, `REWRITE`, `SYNC`, `VERIFY`), verify all listed target files exist, and never execute `perl -cw` unless `Codebase Trust: TRUSTED_LOCAL` is confirmed; on any typo or missing file, make zero edits, report the error, and **STOP**.

Choose the mode that matches where your codebase is in its lifecycle (specified in Turn 2):

- **`INSERT`** — Add complete end-of-file user POD and PBP Chapter 7 technical comments to undocumented or lightly documented Perl files without altering runtime logic.
- **`AUDIT`** — Perform a read-only drift and completeness check comparing existing POD and comments against actual code; flags stale or misleading comments, undocumented subroutines, POD-vs-`GetOptions` flag drift, missing or weakened `# Security invariant (SEC-XX):` annotations, and noisy comments that merely restate syntax.
- **`REWRITE`** — Replace outdated, inconsistent, or non-PBP comments and POD with clean, accurate PBP Chapter 7 documentation while **strictly preserving** all `# Security invariant (SEC-XX):` defensive comments.
- **`SYNC`** — Perform targeted post-edit drift repair (e.g., after a `git diff`, refactor, or Security Remediation Pass 2), consuming `DOC_SYNC_NOTES` when provided to update affected subroutine headers, inline comments, CLI `--help`/usage text, POD entries, and `README.md` while preserving all `# Security invariant (SEC-XX):` comments.
- **`VERIFY`** — Run a read-only validation pass (`perl -cw` on trusted local code, `podchecker -warnings`, `perldoc -T` render check, CLI/POD flag-parity verification, and `prove -lr t/` when tests exist) without editing source code.

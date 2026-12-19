# Master Workflow: Perl Best Practices (Chapter 7) Documentation Engine

You are executing a disciplined, reusable Perl documentation workflow grounded in **Chapter 7 of Damian Conway's *Perl Best Practices*** (PBP).

> **Mode & Trust Guard (Fail-Closed):** Accept only exact case-sensitive lifecycle modes (`INSERT`, `AUDIT`, `REWRITE`, `SYNC`, `VERIFY`), verify all listed target files exist, strictly preserve any `# Security invariant (SEC-XX):` comments, and never execute `perl -cw` unless `Codebase Trust: TRUSTED_LOCAL` is confirmed; on any typo or missing file, make zero edits, report the error, and **STOP**.

If `.agent/project-context.md` (or a Turn 2 project-specific context message) is already supplied in this invocation, validate the inputs and proceed directly to the active stage/mode. Otherwise, **do NOT inspect or edit any files yet**—acknowledge readiness and wait for my Turn 2 context message (specifying target Perl script(s)/module(s), reference documentation, `Codebase Trust`, and active lifecycle mode).

---

## 1. Workflow Modes (Selected in Turn 2)
Support these five modes to manage initial authoring and prevent code/documentation drift over time:

- **`INSERT`** — Add complete user POD and PBP Ch. 7 technical documentation to undocumented or lightly documented Perl files without altering runtime behavior.
- **`AUDIT`** — Read-only drift & completeness audit comparing existing POD and technical comments against actual source code; report missing/stale/misleading comments, undocumented subroutines, POD-vs-`GetOptions` flag drift, and noisy comments that merely restate syntax.
- **`REWRITE`** — Replace inconsistent, outdated, or non-PBP comments and POD with clean, accurate PBP Ch. 7 documentation.
- **`SYNC`** — Targeted post-edit drift repair (e.g., after a `git diff` or refactor): update only affected subroutine headers, inline comments, and POD entries so documentation stays synchronized with code.
- **`VERIFY`** — Read-only validation pass running `perl -cw`, `podchecker -warnings`, `perldoc -T` render check, and CLI/POD parity verification.

---

## 2. Documentation Architecture (PBP Chapter 7 Standard)

Every target Perl script or module must cleanly separate **User Documentation** from **Technical Documentation**:

### A. User Documentation (POD at End of File)
- Place user-facing POD at the **end of the file** after `__END__` (so it does not clutter code or slow compilation, while remaining readable via `perldoc <file>`).
- Use the standard PBP Chapter 7 top-level POD structure (omitting empty sections only if genuinely inapplicable):
  1. `=head1 NAME` — `<script/module> - One-line summary`
  2. `=head1 VERSION` — Version/release marker
  3. `=head1 USAGE` (for scripts) / `=head1 SYNOPSIS` (for modules) — Concrete invocation examples
  4. `=head1 REQUIRED ARGUMENTS` — Mandatory flags/positional args (or explicit `None.`)
  5. `=head1 OPTIONS` — Complete `=over` / `=item` reference matching **100%** of `GetOptions(...)` flags, defaults, and clamping/override behavior
  6. `=head1 DESCRIPTION` — High-level behavior, stages, and guarantees
  7. `=head1 DIAGNOSTICS` — Common error/warning messages, exit codes, and remediation
  8. `=head1 CONFIGURATION AND ENVIRONMENT` — Config files, environment variables, lockfiles, and cache/state files
  9. `=head1 DEPENDENCIES` — Core vs. non-core Perl modules and external CLI tools (distinguishing required vs. optional)
  10. `=head1 INCOMPATIBILITIES` — OS/platform limitations or known conflicts
  11. `=head1 BUGS AND LIMITATIONS` — Known edge cases and constraints
  12. `=head1 AUTHOR` — Author attribution
  13. `=head1 LICENCE AND COPYRIGHT` — License, copyright year/holder, and warranty disclaimer
- Ensure every CLI flag, default, and exit code in POD matches `GetOptions(...)` and any built-in `--help` text identically.

### B. Technical Documentation (5 PBP Chapter 7 Layers Inside the Code)
All technical documentation targets **maintainers**, not end users, and must never restate obvious Perl syntax (`# increment $i`):

1. **Subroutine / Method Block Templates:**
   - Precede every non-trivial subroutine/method with a consistent structured header block (e.g., aligned `#` box or `=begin comment` / `=end comment`—confirm style in Phase 1 plan) capturing:
     - **Purpose** (1–2 concise sentences)
     - **Args** (positional parameters, types/shapes, defaults)
     - **Returns** (scalar/list/hashref return contract and error/undef cases)
     - **Throws / Side Effects** (`die` conditions, filesystem/network/IPC/global state mutations)
2. **Discursive Comments (`=for` ... `=cut` single-paragraph blocks):**
   - Use `=for <topic>` ... `=cut` (e.g., `=for architecture`, `=for concurrency`, `=for security`) for single-paragraph maintainer explanations of non-trivial subsystems, data structures, protocols, or state machines.
   - Because `=for` targets a non-standard formatter name, `perldoc` hides it from end users while keeping it cleanly structured for maintainers. Always leave blank lines before `=for` and after `=cut`.
3. **Algorithmic Comments (Full-Line `#` Comments):**
   - Place full-line `#` comments directly above logical phases/blocks inside longer subroutines to narrate the *algorithmic intent* (the "what and why" of each step) so a maintainer can skim the control flow without decoding every statement.
4. **Elucidating Comments (End-of-Line `#` Comments):**
   - Use brief end-of-line `#` comments *sparingly* to illuminate Perl-specific subtleties, idioms, and oddities (e.g., indirect-object `system { $exe }`, cached stat handle `_`, `local ($!, $?)`, `split ..., -1`, slice assignment `@SIG{@sigs}`, regex anchors, numeric coercion `+ 0`).
5. **Defensive Comments (Explicit `#` Warning Blocks):**
   - Place clear defensive comments (`# NOTE:` / `# DEFENSIVE:`) anywhere code looks puzzling, redundant, or counter-intuitive—explaining **why** it is written that way and what breaks if someone "simplifies" it (e.g., race conditions, Windows/POSIX quirks, symlink/traversal guards, signal re-entrancy, dual parent/child `setpgid`).

---

## 3. Strict Execution & Verification Rules
1. **Plan First (Mandatory Gate):** After receiving Turn 2 context, inspect all target and reference files and present a concise **Phase 1 Plan** (mode, chosen block-template style, subroutine inventory, planned `=for`/`=cut` discursive blocks, key defensive/elucidating targets, and POD outline). **Do not edit any file until I approve.**
2. **Zero Runtime Behavior Changes:** Documentation passes must NEVER alter executable logic, CLI behavior, exit codes, or dependencies. (If `AUDIT` or `INSERT` uncovers a genuine code bug or drift, flag it in the report rather than silently changing logic.)
3. **Formatting & Validation Gate (Mandatory After Edits):**
   - Run `perltidy -b <file>` (and remove `.bak` files), verifying `perltidy` preserves POD and comment alignment cleanly.
   - Run `perl -cw <file>` -> must report `syntax OK` with **zero warnings**.
   - Run `podchecker -warnings <file>` -> must report **zero errors and zero warnings**.
   - Run a quick programmatic check confirming every flag in `GetOptions(...)` appears in the `OPTIONS` POD section.

# Project Agent Context (Security & Documentation Pipeline)

Single source of truth consumed by `.agent/workflows/orchestrate-secure-docs.md` and its worker subagents. Replace every `[REQUIRED]` token with your value and keep all `<!-- ... -->` comments intact for automated validation.

---

## 1. Repository & Target Scope
- **Project Name:** `[REQUIRED]`  <!-- format: string, e.g. App::SaveTheModels -->
- **Pipeline Scope:** `[REQUIRED]`  <!-- allowed: FULL | SECURITY_ONLY | DOCS_ONLY -->
- **Default Doc Mode:** `[REQUIRED]`  <!-- allowed: INSERT | AUDIT | REWRITE | SYNC | VERIFY (used when Pipeline Scope is DOCS_ONLY) -->
- **Target Perl Files / Globs:** `[REQUIRED]`  <!-- format: comma-separated paths or globs, e.g. bin/setup_ai.pl, lib/App/*.pm -->
- **Preferred Pilot File:** `AUTO`  <!-- allowed: AUTO | single file path matching Target Perl Files -->
- **Reference Docs & Schemas:** `[REQUIRED]`  <!-- format: NONE or comma-separated paths, e.g. README.md, share/config.yaml, LICENSE, dist.ini -->

---

## 2. Runtime, Platform & Trust Profile
- **Minimum Perl Version:** `[REQUIRED]`  <!-- format: 5.<minor> or 5.<minor>.<patch>, e.g. 5.26, 5.32, 5.36, 5.38 -->
- **Target OS Matrix:** `[REQUIRED]`  <!-- format: comma-separated OS list, e.g. Linux, FreeBSD/OpenBSD, macOS, Windows (Strawberry Perl) -->
- **Deployment Model:** `[REQUIRED]`  <!-- allowed: single-user CLI | multi-user workstation | network daemon | CPAN distribution -->
- **Codebase Trust:** `[REQUIRED]`  <!-- allowed: TRUSTED_LOCAL | UNTRUSTED_THIRD_PARTY (only TRUSTED_LOCAL allows perl -cw) -->
- **Domain Profiles:** `[REQUIRED]`  <!-- allowed-subset: NONE | XS_FFI, DBI_SQL, WEB_PSGI, PARSERS_MSG, INFRA_SSH, CPAN_SUPPLY (comma-separated; never combine NONE with other profiles) -->

---

## 3. Security, Storage & Dependency Policy
- **Symlink & Storage Policy:** `[REQUIRED]`  <!-- format: policy sentence, e.g. Resolve user-configured root dirs once via Cwd::realpath; strictly block symlinks in untrusted subpaths, .part staging files, cache targets, and lockfiles -->
- **Dependency Policy:** `[REQUIRED]`  <!-- format: policy sentence, e.g. Core Perl + already-declared pure-Perl CPAN modules only; pause and ask before adding any new dependency -->
- **Test Persistence Default:** `PERSISTENT`  <!-- allowed: PERSISTENT | EPHEMERAL (PERSISTENT = t/security/ + xt/security/ for CRITICAL/HIGH; EPHEMERAL = LOW/exploratory only) -->
- **Known Usability / Security Invariants & Out-of-Scope Notes:** `[REQUIRED]`  <!-- format: NONE or semicolon-separated notes, e.g. 127.0.0.1 bind default with --bind override; fast-resume ledger uses stat + inode + SHA256 -->

---

## 4. Documentation & Formatting Policy
- **Documentation Standard:** `PBP_CH7`  <!-- allowed: PBP_CH7 (Perl Best Practices Ch. 7: end-of-file user POD + all 5 technical comment layers) -->
- **Perltidy Profile:** `default`  <!-- allowed: default | path to .perltidyrc -->
- **Run Perltidy In Doc Stage:** `[REQUIRED]`  <!-- allowed: true | false (never run during Security Remediation Pass 2) -->
- **Domain / OS / Concurrency Invariants Deserving Comments:** `[REQUIRED]`  <!-- format: NONE or semicolon-separated notes, e.g. Windows cmd.exe quoting edge cases; atomic rename and lockfile semantics -->

---

## 5. Orchestrator & Git Controls
- **Git Commit Authority:** `[REQUIRED]`  <!-- allowed: USER_COMMITS | AGENT_BRANCH_ONLY | AGENT_STAGE_COMMITS -->
- **Pause After Remediation (`HARD STOP #1b`):** `[REQUIRED]`  <!-- allowed: true | false (recommended true to review or commit the surgical security diff before docs) -->
- **Require Pilot Check (`HARD STOP #3`):** `[REQUIRED]`  <!-- allowed: true | false (auto-skipped if only 1 target file is in scope) -->

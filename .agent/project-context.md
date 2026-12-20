# Project Agent Context (Security & Documentation Pipeline)

Single source of truth consumed by `.agent/workflows/orchestrate-secure-docs.md` and its worker subagents. Replace every `REQUIRED` token with your value and keep all `<!-- ... -->` comments intact for automated validation.

---

## 1. Repository & Target Scope
- **Project Name:** `AI::SaveTheModels`  <!-- format: string, e.g. App::SaveTheModels -->
- **Pipeline Scope:** `FULL`  <!-- allowed: FULL | SECURITY_ONLY | DOCS_ONLY -->
- **Default Doc Mode:** `REWRITE`  <!-- allowed: INSERT | AUDIT | REWRITE | SYNC | VERIFY (used when Pipeline Scope is DOCS_ONLY) -->
- **Target Perl Files / Globs:** `bin/stm, lib/AI/SaveTheModels.pm, lib/AI/SaveTheModels/*.pm, lib/AI/SaveTheModels/*/*.pm, lib/AI/SaveTheModels/*/*/*.pm`  <!-- format: comma-separated paths or globs, e.g. bin/setup_ai.pl, lib/App/*.pm -->
- **Preferred Pilot File:** `lib/AI/SaveTheModels/Downloader/HTTPTiny.pm`  <!-- allowed: AUTO | single file path matching Target Perl Files -->
- **Reference Docs & Schemas:** `README.md, dist.ini, LICENSE, NOTICE, .perlcriticrc, .perltidyrc, share/catalogs/default.yaml, share/profiles/cpu-only.yaml`  <!-- format: NONE or comma-separated paths, e.g. README.md, share/config.yaml, LICENSE, dist.ini -->

---

## 2. Runtime, Platform & Trust Profile
- **Minimum Perl Version:** `5.36`  <!-- format: 5.<minor> or 5.<minor>.<patch>, e.g. 5.26, 5.32, 5.36, 5.38 -->
- **Target OS Matrix:** `Linux, FreeBSD/OpenBSD/NetBSD, macOS, Windows (Strawberry Perl)`  <!-- format: comma-separated OS list, e.g. Linux, FreeBSD/OpenBSD, macOS, Windows (Strawberry Perl) -->
- **Deployment Model:** `CPAN distribution`  <!-- allowed: single-user CLI | multi-user workstation | network daemon | CPAN distribution -->
- **Codebase Trust:** `TRUSTED_LOCAL`  <!-- allowed: TRUSTED_LOCAL | UNTRUSTED_THIRD_PARTY (only TRUSTED_LOCAL allows perl -cw) -->
- **Domain Profiles:** `CPAN_SUPPLY`  <!-- allowed-subset: NONE | XS_FFI, DBI_SQL, WEB_PSGI, PARSERS_MSG, INFRA_SSH, CPAN_SUPPLY (comma-separated; never combine NONE with other profiles) -->

---

## 3. Security, Storage & Dependency Policy
- **Symlink & Storage Policy:** `Allow user-configured root directories (--dir / base_dir and --models-dir / models_dir) to be symlinks or mount points resolved once via Cwd::realpath; strictly block symlinks (via O_NOFOLLOW where supported and assert_not_symlink) and enforce root containment in all untrusted subpaths, .part download staging files, state/ledger JSON files, archives, engine build trees, and .stm*.lock lockfiles`  <!-- format: policy sentence, e.g. Resolve user-configured root dirs once via Cwd::realpath; strictly block symlinks in untrusted subpaths, .part staging files, cache targets, and lockfiles -->
- **Dependency Policy:** `Core Perl 5.36+ modules plus CPAN modules already declared in dist.ini (including MSWin32 OSPrereqs Win32API::File / Win32::Console::ANSI and Test2::V0 in tests) only; pause and ask before adding any new dependency`  <!-- format: policy sentence, e.g. Core Perl + already-declared pure-Perl CPAN modules only; pause and ask before adding any new dependency -->
- **Test Persistence Default:** `PERSISTENT`  <!-- allowed: PERSISTENT | EPHEMERAL (PERSISTENT = t/security/ + xt/security/ for CRITICAL/HIGH; EPHEMERAL = LOW/exploratory only) -->
- **Known Usability / Security Invariants & Out-of-Scope Notes:** `Inference servers bind 127.0.0.1:8080 by default with validated HOST/PORT or --host/--port override; preserve 100% compatibility with SaveTheModels v1 ai_config.yaml catalogs, .verified_hashes.json (size + mtime + SHA256 fast-resume ledger), and .installed_catalog.json; scope HF_TOKEN strictly to https://huggingface.co via mode-0600 temporary curl -K files and strip credentials on cross-origin HTTP redirects; treat ai_config.yaml as potentially shared/untrusted during audit (flag risky config-driven command/module/URL sinks with ergonomic guardrails); engine/Python build failures during stm pull remain non-fatal by default unless --fail-fast is set`  <!-- format: NONE or semicolon-separated notes, e.g. 127.0.0.1 bind default with --bind override; fast-resume ledger uses stat + inode + SHA256 -->

---

## 4. Documentation & Formatting Policy
- **Documentation Standard:** `PBP_CH7`  <!-- allowed: PBP_CH7 (Perl Best Practices Ch. 7: end-of-file user POD + all 5 technical comment layers) -->
- **Perltidy Profile:** `.perltidyrc`  <!-- allowed: default | path to .perltidyrc -->
- **Run Perltidy In Doc Stage:** `true`  <!-- allowed: true | false (never run during Security Remediation Pass 2) -->
- **Domain / OS / Concurrency Invariants Deserving Comments:** `Windows CreateProcess quoting and .bat/.cmd shim rejection; Win32API::File::MoveFileEx atomic replace and volume/UNC path canonicalization; sorted canonical-path PID-reentrant advisory flock() locking (O_NOFOLLOW + FD_CLOEXEC, never unlinking lockfiles on release) across .stm.lock, .stm.base.lock, and <config>.lock; Proc::Background multi-worker download pool supervision, incremental 8 MiB/tick SHA256 verification, two-round HTTP Range 206/416 recovery, and signal-safe ledger flushing; Ed25519 manifest/feed verification and air-gapped verification invariants; preserve Dist::Zilla # ABSTRACT: and # VERSION markers in code while placing user POD after 1; and __END__, and check CLI flag parity against CLI::Osprey option declarations`  <!-- format: NONE or semicolon-separated notes, e.g. Windows cmd.exe quoting edge cases; atomic rename and lockfile semantics -->

---

## 5. Orchestrator & Git Controls
- **Git Commit Authority:** `USER_COMMITS`  <!-- allowed: USER_COMMITS | AGENT_BRANCH_ONLY | AGENT_STAGE_COMMITS -->
- **Pause After Remediation (`HARD STOP #1b`):** `true`  <!-- allowed: true | false (recommended true to review or commit the surgical security diff before docs) -->
- **Require Pilot Check (`HARD STOP #3`):** `true`  <!-- allowed: true | false (auto-skipped if only 1 target file is in scope) -->

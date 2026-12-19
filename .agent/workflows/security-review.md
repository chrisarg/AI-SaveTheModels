# Workflow: Adversarial Security Review (Read-Only)

Open a fresh session (in the project's root directory if using a coding agent). This workflow uses a **2-turn structure**: paste **Turn 1** first to establish the Perl/cross-platform audit standard, then paste **Turn 2** with your project-specific threat model and usability profile.

---

## Turn 1 — Reusable Master Prompt (Read-Only Perl & Cross-Platform Security Audit)

Do NOT modify any source files. Perform a read-only security and coding-safety audit of the files specified in `.agent/project-context.md` or Turn 2. If `.agent/project-context.md` (or a filled Turn 2 reply) is already supplied in this invocation, validate it against the Input Guard below and proceed directly to the audit; otherwise wait for Turn 2 before inspecting code or writing the audit report.

> **Input Guard (Fail-Closed):** Before reading code, validate the active input source (`.agent/project-context.md` when supplied, otherwise the user's Turn 2 reply—ignoring the blank Turn 2 template at the bottom of this file): confirm no `[...]` placeholders remain, `Minimum Perl Version` matches `5.<minor>` or `5.<minor>.<patch>`, `Codebase Trust` is strictly `TRUSTED_LOCAL` or `UNTRUSTED_THIRD_PARTY`, and `Domain Profiles` is strictly `NONE` or a comma-separated subset of `XS_FFI`, `DBI_SQL`, `WEB_PSGI`, `PARSERS_MSG`, `INFRA_SSH`, `CPAN_SUPPLY` (never combining `NONE` with other profiles). On any invalid or ambiguous value, assume `UNTRUSTED_THIRD_PARTY` (zero `perl -cw` execution), report the error, and **STOP**.

### 1. Map Trust Boundaries
- Identify every untrusted or integrity-sensitive input: network APIs, HTTP headers/redirects, remote filenames/metadata, CLI args, environment variables, IPC streams, persisted cache/state files, and local or repo-resident config files (do not blindly trust local config files against poisoned clones, shared-directory tampering, or world-writable permissions).
- Explicitly separate **user-configured root directories** (where legitimate user symlinks to external storage may be allowed per Turn 2) from **untrusted subpaths, staging/`.part` files, lockfiles, and cache targets** (which require strict containment and symlink rejection).

### 2. Trace Sources to Sinks (Language- & OS-Specific Rigor)
Audit every applicable category against the **Minimum Perl Version** and **Target OS Matrix** declared in Turn 2:

- **Perl I/O & Command Execution:**
  - 2-argument `open()` and bare `<>` diamond operator (require 3-argument `open` and double-diamond `<<>>` when Minimum Perl Version `>= 5.22`, or an explicit safe file-opening loop for older floors).
  - Single-element `system(@cmd)` / `exec(@cmd)` silent shell fallback (require indirect-object `system { $cmd[0] } @cmd` or `IPC::System::Simple`).
  - Backticks / `qx//`, piped opens, argument injection (missing `--` terminators), and Windows `CreateProcess`/`.bat`/`.cmd` quoting hazards and `system(1, ...)` semantics.
- **Dynamic Evaluation, Regexes & Deserialization:**
  - String `eval`, `s///ee`, unescaped `\Q...\E` interpolation of untrusted data into regexes, `use re 'eval'` (`(?{ ... })`), and ReDoS catastrophic backtracking.
  - Blessed-object RCE in `YAML::Load`, `YAML::Syck`, `YAML::XS` (`$YAML::XS::LoadBlessed`), and `Storable::thaw`/`retrieve`.
  - `@INC` and loader hijacking: relative `do $file`, `use lib '.'`, `PERL_USE_UNSAFE_INC`, dynamic `require $var`, and untrusted `%ENV` propagation (`PATH`, `PERL5LIB`, `PERL5OPT`, `LD_PRELOAD`).
- **Path, Encoding & Filesystem Safety:**
  - `..` traversal, absolute/drive paths, embedded NUL-byte (`\0`) truncation before C/OS syscalls, and `:utf8` (unvalidated) vs. `:encoding(UTF-8)` (strict) I/O layers at trust boundaries.
  - Symlink following and TOCTOU races (`-l $path` followed by `open` instead of atomic `sysopen` with `O_NOFOLLOW | O_CREAT | O_EXCL` where supported), lockfiles, predictable temp paths (require `File::Temp`), and overly permissive file modes (require `0600`/`0700` for secrets/state).
  - Windows filesystem semantics: UNC paths (`\\server\share`), drive-relative paths (`C:foo`), reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`9`, `LPT1`–`9`), and NTFS Alternate Data Streams (`file.txt:stream`).
- **Secrets, Cryptography & Transport:**
  - Credentials/tokens exposed in child process `argv`, `stderr`/`die` messages, logs, or temp files; cross-origin HTTP redirect credential leaks; plaintext or scheme downgrades (`http://`, `file://`).
  - `HTTP::Tiny` TLS verification trap: `verify_SSL` defaults to `0` prior to v0.083 (Perl `< 5.38`); require explicit `verify_SSL => 1` regardless of Perl floor plus explicit `IO::Socket::SSL` / `Mozilla::CA` availability checks.
  - Insecure `rand()` for tokens/nonces/temp filenames (require `Crypt::URandom` or `File::Temp`), non-constant-time secret comparisons (`eq`), and weak hashes (MD5/SHA-1) used for integrity or authentication.
- **Injection, Parsing & Resource Exhaustion (DoS):**
  - Code/template generation, YAML/JSON edge cases (duplicate keys, anchor/alias bombs), quoted flag tokenization, and terminal ANSI escape injection (`\x1b[...`).
  - Unbounded HTTP/file memory reads, missing network timeouts, and archive extraction bombs (`Archive::Tar` / `Archive::Zip` traversal and decompression ratios).
- **Concurrency, IPC, Signals & Global Error State:**
  - Framing/newline injection in worker IPC, re-entrant signal handlers, duplicate-target races, and failure to `local`ize `$!`, `$?`, `$@`, and `$^E` inside `END`, `DESTROY`, and `%SIG` handlers.
- **Network Defaults & Supply Chain:**
  - `0.0.0.0` binds instead of `127.0.0.1`, unverified downloads, missing checksum verification, unpinned external artifacts, and unsafe build/toolchain invocations.
- **Perl Runtime, Type & Context Traps:**
  - **List-context hash smuggling:** Unwrapped list-returning calls inside hash constructors (`{ k => $q->param('k'), role => 'guest' }` or regex captures) allowing multi-value key/value shifting; require explicit `scalar(...)` wrappers.
  - **Symbolic references & dynamic dispatch:** Missing `use strict 'refs'` or scoped `no strict 'refs'`, untrusted dereferencing (`$$name`, `&{$fn}`, `*{$sym}`), and unvalidated dynamic class/method dispatch (`$obj->$method`, `$class->new`, including `DESTROY`/`AUTOLOAD`/`import`).
  - **Format-string & `pack`/`unpack` memory primitives:** Untrusted format strings in `printf`/`sprintf` (OOM DoS via huge widths or `%3$s` argument leakage) and untrusted `pack`/`unpack` templates (`p`/`P` dereferencing arbitrary addresses as C pointers).
  - **Unicode & dual-encoding bypasses:** Security regex validators missing `/a` (`\d`, `\w`, `\s` matching non-ASCII Unicode digits/letters), `SvUTF8` byte-vs-character upgrade bugs corrupting HMACs/digests/length checks, and Bidi/homoglyph spoofing (`U+202E` RLO) in filenames or logs.
  - **Loose coercion & `Inf`/`NaN` bypasses:** Numeric `==` used on strings (`"admin" == 0`), and `Scalar::Util::looks_like_number` accepting `Inf`/`-Inf`/`NaN` (where bounds checks like `die if $n > $MAX` silently pass for `NaN`).
  - **`CORE::glob()` whitespace splitting:** Using `glob($path)` or `<$dir/*.txt>` on variable paths; require `File::Glob::bsd_glob($pat, GLOB_ERR)` or `opendir`/`readdir`.
  - **Permissions, privilege dropping & FD leaks:** Creating secret files then calling `chmod 0600` (TOCTOU window; require atomic `sysopen(..., 0600)` or tightly scoped `umask 0077`), dropping UID (`$<`/`$>`) before GID (`$(`/`$)`), ignoring `$!`/supplementary groups, or raising `$^F` / `POSIX::dup2` leaking file descriptors across `exec()`.
  - **Secret exposure in stack traces & weak untainting:** Passing raw secret scalars through call paths formatted by `Carp::confess`, `Devel::StackTrace`, or `Data::Dumper` (prefer redacted wrapper objects with overloaded stringification), and lazy `-T` untainting regexes (`/(.*)/`).
  
### 2b. Optional Domain Add-On Checklists (Activate per Turn 2)
Apply only the domain profiles listed in Turn 2 (`Domain Profiles`). Skip unlisted profiles unless code inspection clearly reveals an undeclared attack surface (in which case flag it briefly in the report):

- **`XS_FFI` (XS, `Inline::C`, `FFI::Platypus`, C/Assembly Boundaries):**
  - `SvPV_nolen` used instead of `SvPVbyte` + `STRLEN` length checks (allowing embedded `\0` truncation or unvalidated UTF-8 byte lengths).
  - Silent integer narrowing (`IV`/`UV` to `int`/`uint32_t`) and unchecked `n * elem_size` overflows before `Newx`/`malloc`.
  - Raw `char*` pointers held across Perl callbacks (reallocation/UAF), mismatched `SvREFCNT_inc`/`dec`, missing `ENTER`/`SAVETMPS`/`FREETMPS`/`LEAVE`, and `croak()` unwinding across C++ frames or held C locks/allocations.
  - `Inline::C` writing build artifacts into shared/world-writable `_Inline` caches; `FFI::Platypus` loading libraries via relative names or writable `RPATH`/`LD_LIBRARY_PATH` instead of pinned paths/SONAMEs.
- **`DBI_SQL` (`DBI`, `DBIx::Class`, `SQL::Abstract`):**
  - Variable interpolation into `$dbh->do`/`prepare`/`select*` instead of `?` bind placeholders; dynamic identifiers (`ORDER BY`, column/table names) without a static allowlist.
  - Missing `RaiseError => 1` (silent failures) or active `PrintError => 1` (leaking SQL/secrets to `STDERR`).
  - Raw decoded JSON/query hashrefs passed straight into `SQL::Abstract` or `DBIx::Class` `->search($params)` (operator injection such as `{ '!=' => undef }` or `{ '-or' => [...] }`).
  - Reusing a parent `$dbh` across `fork()` without `AutoInactiveDestroy => 1` and fresh child handles; missing explicit bind types (`SQL_INTEGER`, `SQL_BLOB`) where scalar stringification alters semantics.
- **`WEB_PSGI` (PSGI/Plack, Mojolicious, Dancer2, Templates):**
  - Weak/hardcoded session secrets, missing `HttpOnly`/`Secure`/`SameSite` cookie flags, trusting `X-Forwarded-*` headers without an allowlisted reverse-proxy CIDR, and Host-header poisoning.
  - SSTI and escaping gaps: `Template::Toolkit` with `EVAL_PERL => 1`, `ABSOLUTE => 1`, `RELATIVE => 1`, or unescaped output (no auto-escape by default); Mojolicious `<%==` raw output.
  - CRLF (`\r\n`) header/redirect injection, missing CSRF protection on state-changing routes, permissive CORS (`*` with credentials), and SSRF reaching loopback/metadata IPs (`127.0.0.1`, `169.254.169.254`, `::ffff:127.0.0.1`, DNS rebinding).
- **`PARSERS_MSG` (XML, Email/SMTP, CSV):**
  - `XML::LibXML` parsing without explicit `no_network => 1`, `expand_entities => 0`, and `load_ext_dtd => 0` (XXE and entity-expansion bombs), plus `XML::Twig`/`XML::Simple` entity hazards.
  - Email header injection (`\r\nBcc:`) in `Email::Sender`/`MIME::Lite`/`Net::SMTP` and leading-`-` sender addresses passed to `sendmail` without `--`.
  - Unneutralized CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) exported via `Text::CSV_XS` for spreadsheet consumers.
- **`INFRA_SSH` (`Net::OpenSSH`, `Rex`, Remote Orchestration):**
  - `StrictHostKeyChecking=no` or `UserKnownHostsFile=/dev/null` disabling MITM protection.
  - Remote shell double-evaluation via string interpolation (`$ssh->capture("cmd $arg")`); require `$ssh->shell_quote` or passing untrusted payloads over `stdin`.
  - SSH `ControlPath` multiplexing sockets placed in `/tmp` or shared directories instead of a `0700` user-private directory.
- **`CPAN_SUPPLY` (CPAN Distributions & Build-Time Security):**
  - `Makefile.PL` / `Build.PL` downloading remote binaries/tarballs without pinned SHA-256 verification or running untrusted shell commands at install time.
  - Unpinned transitive dependencies in `cpanfile.snapshot`, vendored C libraries with known CVEs, and missing `CPAN::Audit` checks.
  - `FindBin` or `File::ShareDir` resolution assumptions vulnerable to symlinked invocations in multi-user or privileged contexts.

### 3. Verify, Don't Guess — Safely
- You may run read-only inspection commands or isolated synthetic one-liners against core Perl modules (e.g., checking `File::Spec` behavior without loading project files) to confirm runtime semantics.
- **Perl `BEGIN` Execution Guardrail:** NEVER execute `perl -cw`, `perl -e 'use ...'`, or run any audited target script/module unless Turn 2 explicitly declares `Codebase Trust: TRUSTED_LOCAL` (or execution is confined inside a disposable container/sandbox). In Perl, compile-time syntax checks execute `BEGIN`, `CHECK`, `UNITCHECK`, and `use` blocks.

### 4. Report & Handoff Format (`SECURITY_AUDIT.md`)
Write the complete report to `SECURITY_AUDIT.md` (no other file writes permitted) using stable finding IDs (`SEC-01`, `SEC-02`, ...):

1. **Audit Metadata Header:** Date, Target Files, Minimum Perl Version, Target OS Matrix, Deployment Model, Domain Profiles, Codebase Trust, Symlink Policy, and Dependency Policy (copied verbatim from Turn 2).
2. **Summary Table:**
   `| ID | Severity (CRITICAL/HIGH/MEDIUM/LOW) | File:Lines | Vulnerability | Precondition / Attack Surface | Usability / Breaking Impact | Confidence (1-10) |`
3. **Detailed Findings (`SEC-01`, ...):** For each finding, provide exact code evidence, a concrete exploit or failure scenario, and a minimal idiomatic fix that respects the declared Minimum Perl Version, Dependency Policy, and user ergonomics (including plain-English error diagnostics and opt-in override flags where hardening changes defaults).
4. **Deferred & Accepted Risks Ledger (Empty Placeholder):** Include a `## Deferred & Accepted Risks` section at the bottom of `SECURITY_AUDIT.md` with the table header below, ready to be populated during triage or Pass 2:
   `| ID | Disposition (DEFERRED/ACCEPTED) | Rationale | Compensating Controls | Review Trigger |`
5. **Triage Stop:** Stop immediately after producing `SECURITY_AUDIT.md` and ask which finding IDs I want to `APPROVE` (fix in Pass 2), `DEFER`, or `ACCEPT RISK`. Do not edit any source code.

---

## Turn 2 — Project Threat Model & Usability Profile Template

Paste and fill in the fields below once the agent acknowledges Turn 1:

```markdown
### Project Security Context
- **Target Files / Directories:** [e.g., `bin/setup_ai.pl`, `lib/App/...`]
- **Reference Docs:** [e.g., `README.md`, `share/ai_config.yaml`, `dist.ini`]
- **Minimum Perl Version:** [e.g., `5.26` | `5.32` | `5.36` | `5.38`]
- **Target OS Matrix:** [e.g., Linux, FreeBSD/OpenBSD, macOS, Windows (Strawberry Perl)]
- **Deployment Model:** [e.g., single-user CLI | multi-user workstation | network daemon | CPAN distribution]
- **Domain Profiles:** [`NONE` | comma-separated subset of `XS_FFI`, `DBI_SQL`, `WEB_PSGI`, `PARSERS_MSG`, `INFRA_SSH`, `CPAN_SUPPLY`]
- **Codebase Trust:** [`TRUSTED_LOCAL` (compile-time checks allowed) | `UNTRUSTED_THIRD_PARTY` (static inspection only)]
- **Symlink & Storage Policy:** [e.g., Resolve user-configured root directories once via `Cwd::realpath` (allow external drive symlinks); strictly block symlinks in untrusted subpaths, `.part` staging files, and lockfiles]
- **Dependency Policy:** [e.g., Core Perl + already-declared pure-Perl CPAN modules only; pause and ask before recommending new dependencies]
- **Known Security / Usability Invariants & Out-of-Scope Notes:** [e.g., LAN bind must remain available via explicit `--bind` flag; resume ledger relies on `stat` + inode + SHA256]
```

# AI::SaveTheModels (`SaveTheModels` v2)

Modern, CPAN-ready, cross-platform Perl distribution (`AI::SaveTheModels`) and unified CLI (`stm`) for **discovering, archiving, cryptographically verifying, compiling engines for, and locally executing open-weight AI models** across **Linux, macOS, BSD, and Windows**.

> **The freedom to compute — to inspect, share, verify, and execute mathematical weights on machines you own — is freedom of speech and freedom of inquiry.**

---

## Key Capabilities

- **Unified `stm` CLI & Programmatic Perl API:** Replaces v1's separate scripts with a clean git-style `CLI::Osprey` interface (`init`, `doctor`, `build`, `pull`, `verify`, `scan`, `check-updates`, `run`, `list`, `size`, `manifest`, `export-launcher`, `remove` / `rm`) backed by the reusable `AI::SaveTheModels` Perl library.
- **Seamless v1 Compatibility + Bundled Hardware Profiles:** Reads v1 `ai_config.yaml` files directly without modification, or generates ready-to-use v2 configs via `stm init --profile <name>` across 10 bundled GPU/CPU profiles (`volta-12gb`, `pascal-12gb`, `turing-16gb`, `ampere-24gb`, `ada-24gb`, `blackwell-32gb`, `apple-silicon`, `vulkan`, `rocm`, `cpu-only`).
- **Pluggable Model Sources (`Role::Source`):**
  - **Hugging Face Hub (`Source::HuggingFace`):** `/api/models`, recursive `/tree/main`, `lfs.oid` SHA256 digests, dual-license-aware permissive SPDX filtering.
  - **`theaidb.org` (`Source::TheAIDB`):** `/api/v1/search`, `/repos`, `/tags`, `/trending`, `/stats`, repository file manifests, independent SHA256 cross-verification, and `CryptX` (`Crypt::PK::Ed25519`) signed export verification & offline caching.
  - **`Source::Whisper`** (`ggerganov/whisper.cpp` & `akashmjn/tinydiarize-whisper.cpp`) and **`Source::DirectURL`**.
- **Pluggable Engines & Builders (`Role::Engine` / `Role::Builder`):**
  - Built-in engines: **`llama.cpp`**, **`whisper.cpp`**, **`stable-diffusion.cpp`**, **`Strata`** (`Niko1221/Strata`), **`PythonVenv`** (`pip` / `uv`), and **`Generic`** (declarative YAML-only driver).
  - Builders: `cmake`, `cargo`, `make` (BSD `gmake`-aware), `release_binary` (HTTPS + SHA256 + safe tar extraction), `python_venv`, `alien` (`Alien::Base` adapter), and `system_tool`, with optional offline archiving of engine sources/tarballs.
  - **Non-fatal build stages by default:** Missing compilers, GPU SDKs, or Python never block weights-only archival unless `--fail-fast` is passed.
- **Resumable Cross-Platform Transfer Pipeline:** `Proc::Background` worker pool supervisor driving `curl` (with pure-Perl streaming `HTTP::Tiny` fallback when `curl` is absent), two-round atomic `.part` staging, HTTP 416 range resets, `.verified_hashes.json` stat-fingerprint caching, exclusive `.stm.lock` locking, and signal-safe teardown.
- **Online & Air-Gapped Cryptographic Auditing:** Deep uncached SHA256 bit-rot audits online (`stm verify --source huggingface,theaidb`) and offline (`stm manifest export --sign-key ...` + `stm verify --offline --manifest ... --public-key ...`).

---

## Installation

### From CPAN or Git Clone

Requires **Perl 5.36+**:

```bash
# Install from CPAN (auto-installs all required Perl dependencies):
cpanm AI::SaveTheModels

# Or from a git checkout:
git clone https://github.com/chrisarg/AI-SaveTheModels.git
cd AI-SaveTheModels
cpanm --installdeps .
```

### Dependency & `Alien::*` Policy

- **Zero hard `Alien::*` prerequisites:** Archiving and verifying terabytes of weights requires no C/C++ compiler or GPU SDK.
- **Recommended speedups (`recommends`):** `Term::ReadKey` and `Cpanel::JSON::XS` (graceful fallbacks built in).
- **Windows helpers (`OSPrereqs / MSWin32`):** `Win32::Console::ANSI` and `Win32API::File` are requested only on Windows.
- **Soft `Alien::*` interoperability:** External tools (`curl`, `cmake`, `gmake`) resolve strictly in order:
  `explicit path -> system PATH -> installed Alien::* module (bin_dir) -> graceful fallback`.
  Any future `Alien::Base` engine package can be wired directly via `builder: alien` + `alien_module: Alien::LlamaCpp`.

Run **`stm doctor`** at any time to inspect your Perl stack, optional `Alien::*` providers, host tools, GPU SDKs, and OS-specific install commands:

```bash
stm doctor
```

---

## Quick Start

```bash
# 1. Inspect your environment and get OS-specific package install hints:
stm doctor

# 2. Generate a v2 ai_config.yaml for your GPU (or use an existing v1 ai_config.yaml):
stm init --list-profiles
stm init --profile volta-12gb --out ai_config.yaml

# 3. Inspect catalog entries and measure exact download sizes before pulling:
stm list --config ai_config.yaml
stm size --config ai_config.yaml --tiers sweetspot,rag

# 4. Archive and SHA256-verify weights (weights-only archival needs no compiler/Python):
stm pull --config ai_config.yaml \
    --models-dir /mnt/storage/ai-models \
    --tiers sweetspot,rag \
    --skip-build --skip-python \
    --parallel 4

# 5. Export an Ed25519-signed air-gapped manifest and verify offline:
stm manifest keygen --key-prefix archive-key
stm manifest export --models-dir /mnt/storage/ai-models \
    --out /mnt/storage/ai-models/manifest.json \
    --sign-key archive-key.key.pem
stm verify --offline --models-dir /mnt/storage/ai-models \
    --manifest /mnt/storage/ai-models/manifest.json \
    --public-key archive-key.pub.pem

# 6. Build local engines and launch a model (binds to 127.0.0.1:8080 by default):
stm build --config ai_config.yaml --dir ~/local-ai --jobs 8
stm run qwen3-14b --quant Q8_0 -c 32768

# 7. Optional: export a standalone zero-dependency run_model.pl launcher:
stm export-launcher --config ai_config.yaml --dir ~/local-ai

# 8. Reclaim disk space safely (dry-run preview, per-quant pruning, orphans, or engines):
stm rm --models qwen3-14b --keep-default-quant --dry-run
stm rm --parts --yes
```

---

## Hardware Profile Matrix

| Profile | Target Hardware | `llama.cpp` / `whisper.cpp` | `stable-diffusion.cpp` | PyTorch Wheels |
| :--- | :--- | :--- | :--- | :--- |
| `pascal-12gb` | GTX 10xx, P100 (`sm_61`) | CUDA 12.6 (`61`) | Vulkan (`-DSD_VULKAN=ON`) | `cu126` (`torch==2.14.0`) |
| `volta-12gb` | Titan V, V100 (`sm_70`) | CUDA 12.6 (`70`) + Vulkan | Vulkan (`-DSD_VULKAN=ON`) | `cu126` (`torch==2.14.0`) |
| `turing-16gb` | RTX 20xx, T4 (`sm_75`) | CUDA 12.8+ (`75`) | CUDA (`75`) | `cu128` |
| `ampere-24gb` | RTX 3090, A100 (`sm_80;86`) | CUDA 12.8+ (`80;86`) | CUDA (`80;86`) | `cu128` |
| `ada-24gb` | RTX 4090, L40S (`sm_89`) | CUDA 12.8+ (`89`) | CUDA (`89`) | `cu128` |
| `blackwell-32gb` | RTX 5090, B200 (`sm_120`) | CUDA 12.8+/13 (`120`) | CUDA (`120`) | `cu128` |
| `apple-silicon` | Apple M1–M4 | Metal (`-DGGML_METAL=ON`) | Metal (`-DSD_METAL=ON`) | Default PyPI (MPS) |
| `vulkan` | AMD / Intel Vulkan GPUs | Vulkan (`-DGGML_VULKAN=ON`) | Vulkan (`-DSD_VULKAN=ON`) | CPU wheels |
| `rocm` | AMD Radeon / Instinct | HIP (`-DGGML_HIP=ON`) | HIPBLAS (`-DSD_HIPBLAS=ON`) | `rocm6.2` |
| `cpu-only` | CPU / Headless Archival NAS | CPU | CPU | CPU wheels |

---

## Discovering Models with `theaidb.org` & Hugging Face

```bash
# Discover open-weight GGUF models on theaidb.org (permissive licenses only by default):
stm scan --source theaidb --search Qwen --limit 10 --dry-run

# Discover on Hugging Face and append cleanly preserving YAML comments:
stm scan --source huggingface --author answerdotai --tier encoders --append

# Cross-verify local weights against both Hugging Face and theaidb.org:
stm verify --config ai_config.yaml --models-dir /mnt/storage/ai-models \
    --source huggingface,theaidb

# Check cataloged repos for upstream file updates:
stm check-updates --config ai_config.yaml --models-dir /mnt/storage/ai-models
```

---

## Extensible Engines: `Strata`, `Generic` YAML Engines & `Alien::*`

Add any future inference engine declaratively in `ai_config.yaml` without modifying Perl code:

```yaml
engines:
  - id: strata
    driver: Strata
    builder: cmake
    repo: https://github.com/Niko1221/Strata.git
    cmake: [-DCMAKE_BUILD_TYPE=Release]

  - id: alien-llama
    driver: LlamaCpp
    builder: alien
    alien_module: Alien::LlamaCpp

  - id: custom-tool
    driver: Generic
    builder: release_binary
    release_url: https://github.com/example/tool/releases/download/v1.0/tool-linux-x86_64.tar.gz
    sha256: "<64-char-sha256>"
    binary: tool-cli
    launch_template: ['{binary}', '--model', '{model_path}', '--port', '{port}', '{flags}', '{extra_args}']
```

---

## Removing Models, Quantizations & Engines (`stm remove` / `stm rm`)

`stm remove` (alias `stm rm`) uses a safe two-phase plan-and-confirm workflow (interactive `[y/N]` prompt on TTYs, `--dry-run` for previews, `--yes` for scripts) protected by PID-reentrant `.stm.lock` / `.stm.base.lock` / `<config>.lock` advisory locks:

```bash
# Preview exact paths and bytes before deleting anything:
stm rm --models qwen3-14b --dry-run

# Reclaim 40-70% space by pruning non-default GGUF quants (keeps all shards of default quant + mmproj/aux):
stm rm --models qwen3-14b --keep-default-quant
stm rm --models qwen3-14b --quant BF16

# Clean up interrupted *.part staging files or unconfigured orphan model directories:
stm rm --parts
stm rm --orphans --dry-run

# Remove a model from disk AND excise its entry from ai_config.yaml (preserving comments):
stm rm --models qwen3-14b --from-config

# Reset an engine's CMake/Cargo build directory (keeps git clone) or remove engine completely:
stm rm --engines llama.cpp --build-only
stm rm --engines llama.cpp                     # preserves <dir>/archives/ by default
stm rm --engines llama.cpp --include-archives  # also deletes offline source/release tarballs
```

---

## Programmatic Perl API

```perl
use v5.36;
use AI::SaveTheModels;

my $stm = AI::SaveTheModels->new(
    config_file => 'ai_config.yaml',
    base_dir    => "$ENV{HOME}/local-ai",
    models_dir  => '/mnt/storage/ai-models',
);

my $diag = $stm->doctor;
my $sz   = $stm->measure_size( models => ['bge-m3'] );
my $pull = $stm->pull(
    models      => ['bge-m3'],
    skip_build  => 1,
    skip_python => 1,
    parallel    => 4,
);
my $rep = $stm->verify(
    offline  => 1,
    manifest => '/mnt/storage/ai-models/manifest.json',
);
```

---

## Security Invariants

1. **Zero Shell Execution:** All subprocesses run via list-form `IPC::Run3`, `Proc::Background`, or indirect-object `exec { $exe } $exe, @args`; `.bat`/`.cmd` shims are ignored on Windows.
2. **HTTPS-Only & Scoped Credentials:** Non-HTTPS URLs and redirect downgrades are rejected; `HF_TOKEN` is sent exclusively to `https://huggingface.co` via mode-`0600` temporary `curl -K` configs (unlinked on exit/signal) and stripped across non-HF HTTP redirects.
3. **Filesystem Hardening:** Path traversal (`..`), drive prefixes, control characters, leading `-` unsafe args, and symlink components/targets are refused.
4. **Loopback Server Defaults:** Local inference servers bind to `127.0.0.1:8080` by default with validated `HOST` and `PORT`.

---

## Testing & Development

```bash
# Unit & mocked integration suite:
prove -lr t/

# Full Dist::Zilla release gate (compile + POD + Perl::Critic + tests):
dzil test --release

# Build CPAN tarball:
dzil build

# Opt-in live API smoke tests (Hugging Face & theaidb.org):
LIVE_TESTING=1 prove -lr t/live/
```

---

## License

Copyright 2026 Christos Argyropoulos.

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

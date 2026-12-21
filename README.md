# AI::SaveTheModels (`SaveTheModels` v2)

OS-agnostic, CPAN-ready modern Perl 5.36+ distribution (`AI::SaveTheModels`), unified command-line interface (`stm`), and declarative YAML catalog (`ai_config.yaml`) to **discover permissively licensed models, compile or install inference engines (`llama.cpp`, `whisper.cpp`, `stable-diffusion.cpp`, `Strata`, `Alien::*`, generic binaries), provision Python `venv` environments, download and cryptographically verify model weights (online and air-gapped offline), launch local inference, and safely manage disk space** across **Linux, macOS, BSD, and Windows**.

All hardware targets, compiler flags, Python wheel URLs, engine definitions, and model catalogs live declaratively in `ai_config.yaml`. You adapt the stack to older or newer GPUs—or expand your archive from **Hugging Face** and **[theaidb.org](https://theaidb.org)**—by selecting a bundled hardware profile or editing YAML rather than modifying Perl code.

* **`ai_config.yaml`** — Central configuration for engine builders, GPU targets, Python packages, and model tiers (100% backwards-compatible with v1 `ai_config.yaml` files, plus v2 `schema_version: 2` profiles and extensible engines).
* **`stm`** — Unified git-style CLI (`doctor`, `init`, `list`, `size`, `build`, `pull`, `verify`, `manifest`, `scan`, `check-updates`, `run`, `export-launcher`, `remove` / `rm`). Engine build and Python `venv` stages during `stm pull` are **non-fatal** by default: if compilers, GPU SDKs, or Python are missing or fail, `stm pull` warns and still downloads and SHA256-verifies all selected model weights.
* **`AI::SaveTheModels`** — Clean, programmatic `Moo` + `Type::Tiny` Perl API backing every `stm` subcommand for custom archival pipelines, NAS automation, and research tooling.
* **`run_model.pl`** *(optional via `stm export-launcher`)* — Standalone zero-dependency Perl launcher wired to your compiled binaries, Python `venv`, and `.installed_catalog.json`.

---

## Why SaveTheModels Exists

**SaveTheModels** was written to ensure that anyone can reliably discover, download, cryptographically verify, and run open-weight AI models on their own hardware amidst an accelerating wave of regulatory capture aimed at severely restricting public access to open-weight Large Language Models (LLMs). History has seen this playbook before: in the 1990s "Crypto Wars," governments and entrenched interests sought to classify open cryptographic software as restricted munitions—an effort ultimately pushed back when courts and civil-liberties advocates established that source code and mathematical algorithms are protected expression. Open model weights and local inference engines occupy that same frontier today: **the freedom to compute—to inspect, share, verify, and execute mathematical weights on machines you control—is freedom of speech and freedom of inquiry.** It is my sincere hope that the code in **SaveTheModels** proves helpful to researchers, builders, and curious minds everywhere who want to preserve open-weight models and experiment with local AI on their own terms and on their own hardware.

For the full background essay on why open-weight archival and durable systems tooling matter, see [*"Printing the Weights: Why Freedom to Compute Is Freedom of Speech—and Introducing `SaveTheModels`"*](https://github.com/chrisarg/SaveTheModels/blob/main/docs/Article.md).

---

## Relationship to SaveTheModels CLI v1 & Migration Guide

`AI::SaveTheModels` is **version 2** of [**SaveTheModels (CLI v1)**](https://github.com/chrisarg/SaveTheModels). Both editions are actively maintained as complementary tools sharing the same security invariants, `.verified_hashes.json` / `.installed_catalog.json` state semantics, and `ai_config.yaml` catalog format:

| Capability | [SaveTheModels CLI v1](https://github.com/chrisarg/SaveTheModels) | `AI::SaveTheModels` (v2 — this repo) |
| :--- | :--- | :--- |
| **Packaging** | Two standalone single-file scripts (`setup_ai.pl`, `scan_hf_models.pl`) | Modular CPAN distribution (`AI::SaveTheModels`) + unified `stm` CLI |
| **Minimum Perl & Dependencies** | System Perl 5 + `YAML::Tiny` + `curl` (zero compiler/XS stack) | Perl 5.36+ + CPAN stack (`Moo`, `CLI::Osprey`, `YAML::PP`, `CryptX`, `Proc::Background`, `HTTP::Tiny`) |
| **When to Choose** | Bare appliances, rescue systems, or older system Perls where you want zero CPAN compilation | Daily-driver workstations, archival servers, air-gapped verification, multi-source discovery, or Perl API integration |
| **Model Sources** | Hugging Face Hub + Whisper GGML + Direct URLs | Hugging Face Hub + **[theaidb.org](https://theaidb.org)** (with Ed25519 signed feed verification) + Whisper + Direct URLs |
| **Download Transport** | `curl` required | `curl` default + pure-Perl streaming `HTTP::Tiny` fallback |
| **Cryptographic Verification** | Online HF `lfs.oid` SHA256 (`--verify` / `--verify-only`) | Online multi-source SHA256 (`huggingface,theaidb`) **+ air-gapped `stm verify --offline`** with Ed25519-signed manifests |
| **Hardware Configuration** | Manual edits to `ai_config.yaml` (`infra` + `python`) | 10 bundled hardware profiles (`stm init --profile <name>`) + seamless v1 `ai_config.yaml` compatibility |
| **Engines & Builders** | `llama.cpp`, `whisper.cpp`, `stable-diffusion.cpp` (CMake) + Python `venv` | Adds `Strata`, `Generic` YAML engines, Cargo, Make (`gmake`), `ReleaseBinary` (HTTPS + SHA256), `Alien::*`, `SystemTool`, and engine source archiving |
| **Lifecycle & Space Reclamation** | Manual directory cleanup | Safe two-phase `stm remove` / `stm rm` (whole models, `--quant`, `--keep-default-quant`, `--parts`, `--orphans`, `--engines`, `--from-config`) |

### CLI v1 → v2 Command Migration Map

Existing v1 `ai_config.yaml` files work unmodified with `stm`—no config conversion is required:

| CLI v1 Command (`setup_ai.pl` / `scan_hf_models.pl` / `run_model.pl`) | CLI v2 Equivalent (`stm`) |
| :--- | :--- |
| `./setup_ai.pl --config ai_config.yaml --list` | `stm list --config ai_config.yaml` *(add `--installed` for installed catalog)* |
| `./setup_ai.pl --tiers sweetspot,rag --dry-run-size` | `stm size --tiers sweetspot,rag` |
| `./setup_ai.pl --skip-build --skip-python --parallel 4` | `stm pull --skip-build --skip-python --parallel 4` |
| `./setup_ai.pl --dir ~/local-ai --models-dir /mnt/ai --jobs 8 --parallel 4` | `stm pull --dir ~/local-ai --models-dir /mnt/ai --jobs 8 --parallel 4` |
| `./setup_ai.pl --dir ~/local-ai --skip-python --skip-models --jobs 8` | `stm build --dir ~/local-ai --skip-python --jobs 8` |
| `./setup_ai.pl --resume --skip-models` | `stm build --resume && stm export-launcher` |
| `./setup_ai.pl --models-dir /mnt/ai --verify-only` | `stm verify --models-dir /mnt/ai` *(or `--offline --manifest ...`)* |
| `./scan_hf_models.pl --author Qwen --limit 30 --dry-run` | `stm scan --source huggingface --author Qwen --limit 30 --dry-run` |
| *(new in v2)* | `stm scan --source theaidb --search Qwen --trending --dry-run` |
| `./scan_hf_models.pl --config ai_config.yaml --check-updates` | `stm check-updates --config ai_config.yaml` |
| `~/local-ai/run_model.pl qwen3-14b --quant Q8_0 -c 32768` | `stm run qwen3-14b --quant Q8_0 -c 32768` *(or export `run_model.pl` via `stm export-launcher`)* |
| *(new in v2)* | `stm doctor`, `stm init --profile ...`, `stm manifest export|verify|keygen`, `stm rm ...` |

---

## 1. Prerequisites & Installation

Prerequisites split into two tiers depending on whether you only want to **discover, download, and cryptographically verify model weights** or also **compile local C/C++/Rust engines and run inference**:

* **Tier 1 — Discovery, Weights-Only Archival & Online/Offline Verification:** **Perl 5.36+**, the `AI::SaveTheModels` CPAN dependencies, and `curl` (recommended for multi-connection HTTP Range resume; if `curl` is absent, `stm` automatically falls back to a pure-Perl streaming `HTTP::Tiny` + `IO::Socket::SSL` downloader). No GPU SDK, `cmake`, `git`, or Python installation is required to archive and verify terabytes of weights (note: installing `CryptX` or `Net::SSLeay` from source via `cpanm` requires a basic C toolchain and OpenSSL headers unless installed via prebuilt OS packages or Strawberry Perl).
* **Tier 2 — Optional Local Engine Builds & Execution (`stm build` / `stm run`):** `git`, `cmake`, a C/C++ compiler toolchain (plus `cargo` only if building Rust engines), GPU SDKs (CUDA / Vulkan / Metal / ROCm), `python3` / `python3-venv` (or `uv`), and `espeak-ng` (for Kokoro TTS). During `stm pull`, missing build tools or failed engine/Python stages are **non-fatal** by default: `stm pull` logs a warning, continues downloading and SHA256-verifying weights, updates `.installed_catalog.json`, and exits with status `1` to flag the incomplete build environment (pass `--skip-build --skip-python` for a clean exit `0` weights-only run, or `--fail-fast` to abort immediately).

### Installing `AI::SaveTheModels`

```bash
# Install from CPAN (auto-installs all required Perl dependencies):
cpanm AI::SaveTheModels

# Or install from a local git checkout:
git clone https://github.com/chrisarg/AI-SaveTheModels.git
cd AI-SaveTheModels
cpanm --installdeps .
```

### Dependency & `Alien::*` Policy

* **Zero hard `Alien::*` prerequisites:** Installing `AI::SaveTheModels` never forces `Alien::cmake3` or `Alien::curl` compilation.
* **Recommended speedups (`recommends`):** `Term::ReadKey` (terminal width probing) and `Cpanel::JSON::XS` (fast JSON serialization), with pure-Perl fallbacks built in.
* **Windows helpers (`OSPrereqs / MSWin32`):** `Win32::Console::ANSI` and `Win32API::File` are requested only on Windows.
* **Soft `Alien::*` interoperability:** External tools (`curl`, `cmake`, `gmake`) resolve strictly in order:
  `explicit path -> system PATH -> installed Alien::* module (bin_dir) -> graceful fallback`.
  Any `Alien::Base` engine distribution can also be wired declaratively in `ai_config.yaml` via `builder: alien` + `alien_module: Alien::LlamaCpp`.

Run **`stm doctor`** at any time to inspect your Perl version, optional CPAN modules, `Alien::*` providers, host tools, GPU SDKs, and OS-specific install commands:

```bash
stm doctor
stm doctor --json
```

### Linux & BSD Host Packages

> **Perl version note:** `AI::SaveTheModels` requires **Perl 5.36+** (shipped natively on Ubuntu 24.04+, Debian 12+, Fedora 38+, Arch, openSUSE Tumbleweed, Alpine 3.18+, FreeBSD 14+, OpenBSD 7.4+). On older LTS releases with Perl < 5.36, install a user-local modern Perl via [`perlbrew`](https://perlbrew.pl) (`perlbrew install perl-5.40.2 && perlbrew switch perl-5.40.2`) or [`plenv`](https://github.com/tokuhirom/plenv).

#### 1. Weights-Only Archival (Host Packages + CPAN Install)

Install `perl`, `curl`, `cpanminus`, and prebuilt SSL/crypto Perl modules (or `gcc`/`make`/`libssl-dev` if installing `CryptX` and `IO::Socket::SSL` straight from CPAN):

* Debian 12+ / Ubuntu 24.04+ / WSL2:
  `sudo apt-get update && sudo apt-get install -y perl curl cpanminus build-essential libssl-dev zlib1g-dev && cpanm AI::SaveTheModels`
* Fedora / RHEL 9+ / Rocky / AlmaLinux:
  `sudo dnf install -y perl perl-App-cpanminus perl-CryptX perl-IO-Socket-SSL curl gcc make openssl-devel && cpanm AI::SaveTheModels`
* Arch Linux:
  `sudo pacman -S --needed perl cpanminus perl-io-socket-ssl curl base-devel openssl && cpanm AI::SaveTheModels`
* openSUSE:
  `sudo zypper install -y perl perl-App-cpanminus perl-IO-Socket-SSL curl gcc make libopenssl-devel && cpanm AI::SaveTheModels`
* Alpine Linux:
  `sudo apk add perl perl-app-cpanminus perl-io-socket-ssl curl build-base openssl-dev zlib-dev && cpanm AI::SaveTheModels`
* FreeBSD:
  `sudo pkg install -y perl5 p5-App-cpanminus p5-CryptX p5-IO-Socket-SSL curl && cpanm AI::SaveTheModels`
* OpenBSD (Perl, Clang, `make`, and LibreSSL headers are included in base):
  `doas pkg_add p5-App-cpanminus p5-CryptX p5-IO-Socket-SSL curl && cpanm AI::SaveTheModels`
* NetBSD:
  `sudo pkgin install perl p5-App-cpanminus p5-IO-Socket-SSL curl && cpanm AI::SaveTheModels`

#### 2. Full Local Engine Builds & Execution

To compile native engines (`llama.cpp`, `whisper.cpp`, `stable-diffusion.cpp`, `Strata`) and provision Python `venv` models, also install Git, CMake, the C/C++ toolchain, libcurl headers, Vulkan headers/shader tools, Python 3, and `espeak-ng`:

* Debian 12+ / Ubuntu 24.04+ / WSL2:
  `sudo apt-get update && sudo apt-get install -y perl cpanminus git cmake build-essential libssl-dev curl libcurl4-openssl-dev libvulkan-dev glslc mesa-vulkan-drivers vulkan-tools spirv-headers python3-venv espeak-ng`
* Fedora / RHEL / Rocky / AlmaLinux (enable EPEL and CRB/PowerTools first on RHEL-compatible distros):
  `sudo dnf install -y perl perl-App-cpanminus git cmake gcc gcc-c++ make openssl-devel curl libcurl-devel vulkan-headers vulkan-loader-devel glslc mesa-vulkan-drivers vulkan-tools spirv-headers python3 espeak-ng`
* Arch Linux:
  `sudo pacman -S --needed perl cpanminus git cmake base-devel openssl curl vulkan-headers vulkan-icd-loader shaderc vulkan-tools spirv-headers python espeak-ng`
* openSUSE:
  `sudo zypper install -y perl perl-App-cpanminus git cmake gcc-c++ make libopenssl-devel curl libcurl-devel vulkan-headers vulkan-devel shaderc vulkan-tools spirv-headers python3 espeak-ng`
* Alpine Linux:
  `sudo apk add perl perl-app-cpanminus git cmake build-base openssl-dev curl curl-dev vulkan-headers vulkan-loader-dev shaderc python3 espeak-ng`
* FreeBSD (uses Clang/LLVM and `gmake`; `Builder::Make` automatically prefers `gmake` on BSD):
  `sudo pkg install -y perl5 p5-App-cpanminus git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python3 espeak-ng`
* OpenBSD:
  `doas pkg_add p5-App-cpanminus git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python3 espeak-ng`
* NetBSD:
  `sudo pkgin install perl p5-App-cpanminus git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python311 espeak-ng`

### macOS (Apple Silicon & Intel)

macOS ships `curl`, though Apple's system Perl may be older than 5.36 depending on macOS release. Install modern Perl and `cpanminus` via Homebrew (or `perlbrew`):

```bash
# Weights-only archival:
brew install perl openssl@3 cpanminus
cpanm AI::SaveTheModels

# Full local engine builds (Metal GPU acceleration) & Python execution:
xcode-select --install
brew install git cmake python espeak-ng
```

### Windows 11

1. *(Required for all modes)* Install [**Strawberry Perl 5.38+ or 5.40+**](https://strawberryperl.com/) (bundles modern `perl`, `cpanm`, MinGW-w64 C toolchain, OpenSSL, `CryptX`, and `IO::Socket::SSL`), then open PowerShell and run:
   ```powershell
   cpanm AI::SaveTheModels
   ```
   (`curl.exe` is built into Windows 10/11, and installation places `stm.bat` directly on your `PATH`.)
2. *(Optional — local engine builds & `stm run` only)* Install **Git for Windows**, **CMake**, **Python 3** (`python.exe`), and **Visual Studio Build Tools** (*Desktop development with C++*) or **Ninja**:
   ```powershell
   winget install Git.Git Kitware.CMake Python.Python.3.12 Microsoft.VisualStudio.2022.BuildTools
   ```
3. *(Optional — GPU builds only)* Install the **NVIDIA CUDA Toolkit** and/or **LunarG Vulkan SDK**.

### GPU Toolkit Requirements *(Optional — Local Engine Builds Only)*

* **Older NVIDIA GPUs (Maxwell `sm_50`, Pascal `sm_61`, Volta `sm_70` e.g. Titan V / V100):** Install **CUDA 12.6** (do not use CUDA 12.8+ or CUDA 13+, which drop Volta/Pascal support in PyTorch wheels). Use `--profile pascal-12gb` or `--profile volta-12gb`.
* **Modern NVIDIA GPUs (Turing `sm_75` through Ada `sm_89` / Hopper `sm_90`):** Install **CUDA 12.8+** or **CUDA 13.0**. Use `--profile turing-16gb`, `--profile ampere-24gb`, or `--profile ada-24gb`.
* **Blackwell NVIDIA GPUs (RTX 50xx `sm_120`, B100/B200 `sm_100`):** Requires **CUDA 12.8+** (or CUDA 13.0) and matching PyTorch `cu128`/`cu130` wheels (`--profile blackwell-32gb`).
* **Apple Silicon (`M1`–`M4`):** Uses macOS Metal via Xcode Command Line Tools (`-DGGML_METAL=ON` / `-DSD_METAL=ON` via `--profile apple-silicon`); no CUDA or Vulkan SDK is needed.
* **AMD / Intel / Vulkan-only or CPU-only:** The CUDA toolkit (`nvcc`) is **not** required when using `--profile vulkan`, `--profile rocm`, or `--profile cpu-only`.

#### Important Notes and Disclaimers (Current as of December 2026)

1. My personal compute stack runs on Armbian/Ubuntu (12 GB NVIDIA Titan V `sm_70` + Vulkan); while `AI::SaveTheModels` passes its full automated unit, release, and live-API test suites (`dzil test --release`), end-to-end native GPU binary execution has not been physically verified by me on macOS, BSD, or Windows hardware.
2. Parallel downloading, HTTP Range resume, SHA256 verification, and fast-skip caching were verified under Ubuntu, WSL2, and Windows (Strawberry Perl) during v1/v2 development, though physical macOS/BSD host verification relies on POSIX parity and automated tests.
3. Even on Ubuntu, my primary focus remains *SavingTheModels*—archiving and cryptographically verifying open weights while they remain freely accessible.

---

## 2. Hardware Profiles & Adapting `ai_config.yaml` for Older vs. Newer GPUs

Unlike v1 (where adapting to a different GPU required manual YAML edits), v2 bundles **10 ready-to-use hardware profiles** via `File::ShareDir` while remaining 100% compatible with hand-tuned v1 `ai_config.yaml` files.

```bash
# List all 10 bundled hardware profiles:
stm init --list-profiles

# Generate a ready-to-use v2 ai_config.yaml for your hardware:
stm init --profile volta-12gb --out ai_config.yaml
stm init --profile ada-24gb --dry-run
```

The `volta-12gb` profile mirrors the original v1 baseline—an older **12 GB NVIDIA Titan V (`sm_70`)** (primarily reserved for accelerating statistical models with `OpenMP` where high `FP64` throughput shines) paired with Vulkan for `stable-diffusion.cpp` and multi-GPU Vulkan fallback in `llama.cpp`.

### GPU Architecture & Bundled Profile Matrix

| Bundled Profile (`stm init --profile`) | GPU Family | `CMAKE_CUDA_ARCHITECTURES` | `stable-diffusion.cpp` Backend | PyTorch `index_url` & `torch_pkgs` |
| :--- | :--- | :--- | :--- | :--- |
| `pascal-12gb` | **Pascal** (GTX 10xx, P100) | `61` (or `60` for P100) | `-DSD_VULKAN=ON` *(CUDA lacks BF16 kernels)* | `cu126` + `torch==2.14.0`, `torchvision==0.29.0` |
| `volta-12gb` | **Volta** (Titan V, V100) | `70` (+ `-DGGML_VULKAN=ON` in `llama.cpp`) | `-DSD_VULKAN=ON` *(avoids `bf16.cu` build error)* | `cu126` + `torch==2.14.0`, `torchvision==0.29.0` |
| `turing-16gb` | **Turing** (RTX 20xx, T4) | `75` | `-DSD_CUDA=ON` (or `-DSD_VULKAN=ON`) | `cu128` + unpinned `torch`, `torchvision`, `torchaudio` |
| `ampere-24gb` | **Ampere** (A100, RTX 30xx) | `80;86` | `-DSD_CUDA=ON` | `cu128` + unpinned `torch`, `torchvision`, `torchaudio` |
| `ada-24gb` | **Ada Lovelace** (RTX 40xx, L40S) | `89` *(edit to `90` for **Hopper** H100/H200)* | `-DSD_CUDA=ON` | `cu128` or `cu130` + unpinned `torch`, `torchvision`, `torchaudio` |
| `blackwell-32gb` | **Blackwell** (RTX 50xx, B100/B200) | `120` *(or `100;120` with datacenter)* | `-DSD_CUDA=ON` | `cu128` or `cu130` + unpinned `torch`, `torchvision`, `torchaudio` |
| `apple-silicon` | **Apple Silicon** (`M1`–`M4`) | *(Metal: `-DGGML_METAL=ON`)* | `-DSD_METAL=ON` | *(omit `index_url`; default PyPI `torch` uses MPS)* |
| `rocm` | **AMD Radeon / Instinct** | *(HIP: `-DGGML_HIP=ON`)* | `-DSD_HIPBLAS=ON` | `https://download.pytorch.org/whl/rocm6.2` |
| `vulkan` | **AMD / Intel Vulkan GPUs** | *(Vulkan: `-DGGML_VULKAN=ON`)* | `-DSD_VULKAN=ON` | `https://download.pytorch.org/whl/cpu` *(or `/xpu` for Intel Arc)* |
| `cpu-only` | **CPU-Only / Headless NAS** | *(CPU only — no GPU flags)* | *(CPU only)* | `https://download.pytorch.org/whl/cpu` |

> **Tip for mixed NVIDIA rigs:** CMake accepts semicolon-separated architectures (e.g., `-DCMAKE_CUDA_ARCHITECTURES=86;89`) or `-DCMAKE_CUDA_ARCHITECTURES=native` to auto-detect installed GPU(s) at build time. You can also keep `-DGGML_VULKAN=ON` alongside `-DGGML_CUDA=ON` in `llama.cpp` when pairing an NVIDIA card with a secondary AMD/Intel Vulkan GPU.

### Example 1: Modern NVIDIA GPU in v2 Schema (e.g., RTX 5090 `120` or RTX 4090 `89`)

```yaml
schema_version: 2
engines:
  - id: llama.cpp
    driver: LlamaCpp
    builder: cmake
    repo: https://github.com/ggml-org/llama.cpp.git
    cmake:
      - -DGGML_CUDA=ON
      - -DCMAKE_CUDA_ARCHITECTURES=120   # 86=RTX 30xx | 89=RTX 40xx | 90=Hopper | 120=RTX 50xx | native
      - -DLLAMA_CURL=ON
      - -DCMAKE_BUILD_TYPE=Release
    targets: [llama-server, llama-cli]

  - id: whisper.cpp
    driver: WhisperCpp
    builder: cmake
    repo: https://github.com/ggml-org/whisper.cpp.git
    cmake:
      - -DGGML_CUDA=ON
      - -DCMAKE_CUDA_ARCHITECTURES=120
      - -DCMAKE_BUILD_TYPE=Release

  - id: stable-diffusion.cpp
    driver: StableDiffusionCpp
    builder: cmake
    repo: https://github.com/leejet/stable-diffusion.cpp.git
    recursive: 1
    cmake:
      - -DSD_CUDA=ON
      - -DCMAKE_CUDA_ARCHITECTURES=120
      - -DCMAKE_BUILD_TYPE=Release

  - id: python-default
    driver: PythonVenv
    builder: python_venv
    venv_name: venv
    index_url: https://download.pytorch.org/whl/cu128   # or cu130 for CUDA 13
    torch_pkgs: [torch, torchvision, torchaudio]
```

### Example 2: Extensible Engines (`Strata`, `Alien::*`, and `Generic` Prebuilt Binaries)

Add new inference runtimes declaratively in `ai_config.yaml` without writing Perl code:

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
    launch_template: ['{binary}', '--model', '{model_path}', '--host', '{host}', '--port', '{port}', '{flags}', '{extra_args}']
```

### Tuning Model `flags` and Quants by VRAM Tier

Starter catalog model `flags` are tuned conservatively to fit on a **12 GB** card. On higher-VRAM GPUs, adjust them for maximum throughput and precision:

* **8–12 GB VRAM (Titan V, RTX 3060 12 GB, RTX 4070 12 GB):** Keep defaults as shipped—`Q4_K_M`/`UD-Q4_K_XL` quants, `-ctk q8_0 -ctv q8_0`, `-ot ".ffn_.*_exps.=CPU"` on 20B–30B MoE models, and `--clip-on-cpu --vae-tiling` on FLUX.1.
* **16 GB VRAM (RTX 4070 Ti Super, RTX 4080, RTX 5080):** Bump 9B–14B dense models to `Q6_K` or `Q8_0` (via `default_quant` or `stm run <id> --quant Q6_K`) and raise `-c 32768`. Keep `-ot ".ffn_.*_exps.=CPU"` on 26B–30B MoE models.
* **24–32+ GB VRAM (RTX 3090, RTX 4090, RTX 5090, L40S, RTX PRO 6000):**
  * **MoE models (`gpt-oss-20b`, `gemma4-26b-moe`, `qwen3-30b-moe`):** Remove `-ot ".ffn_.*_exps.=CPU"` so all routed experts stay resident in VRAM.
  * **Dense LLMs:** Switch `default_quant` (or runtime `--quant`) to `Q8_0`, raise context (`-c 32768` or `-c 65536`), and optionally drop `-ctk q8_0 -ctv q8_0` for unquantized FP16 KV cache.
  * **FLUX.1 (`flux1-schnell`):** Remove `--clip-on-cpu` (and `--vae-tiling` on 24 GB+) and launch with `--quant Q8_0`.
* **Disk space optimization (`defaults.exclude_regex` & `stm rm --keep-default-quant`):** By default, `stm pull` downloads all `.gguf` quants in a repository so you can switch precision offline later. Set `exclude_regex: '(?i)(?:bf16|f16)(?:-\d+-of-\d+)?\.gguf$'` under `defaults:` to skip 16-bit weights (~40% savings), or prune already-downloaded non-default quants later with `stm rm --models <id> --keep-default-quant`.

After changing engine CMake/compiler flags in `ai_config.yaml`, reset and rebuild just the native engines without touching Python or downloaded weights:

```bash
stm rm --engines llama.cpp,whisper.cpp,stable-diffusion.cpp --build-only --yes
stm build --config ai_config.yaml --dir ~/local-ai --skip-python --jobs 8
```

On Windows (PowerShell):

```powershell
stm rm --engines llama.cpp,whisper.cpp,stable-diffusion.cpp --build-only --yes
stm build --config ai_config.yaml --dir "$env:USERPROFILE\local-ai" --skip-python --jobs 8
```

---

## 3. Configuration Structure (`ai_config.yaml`) & Runtime Engine Flags

`AI::SaveTheModels::Config::Loader` loads both **v2 (`schema_version: 2`)** configs and **v1 (`infra:` + `python:`)** configs transparently, normalizing v1 blocks into `EngineSpec` objects automatically.

### Top-Level Keys

* **`schema_version`** *(int, default `2`)*: Configuration schema version (`1` or `2`).
* **`defaults`**: Global settings applied across catalog entries:
  * `quant_regex` *(default `(?i)\.gguf$`)*: Regex selecting which `.gguf` files to pull (`mmproj` files are resolved separately).
  * `exclude_regex` *(default `""`)*: Regex excluding matching filenames (e.g., `bf16`/`f16` GGUFs).
  * `archive_engines` *(bool, default `0`)*: Archive engine git sources / release tarballs into `<dir>/archives/` with SHA256 digests in `engines_manifest.json`.
  * `verify_sources` *(array, default `['huggingface']`)*: Default online verification sources (e.g., `['huggingface', 'theaidb']`).
* **`sources`**: Optional per-source configuration hash (e.g., custom `theaidb` base URL, pinned Ed25519 public key, or cached export settings).
* **`engines`** *(v2; or legacy **`infra`** + **`python`** in v1)*: List of inference engine / runtime specifications:
  * `id`: Unique `SafeEngineId` (`[A-Za-z0-9][A-Za-z0-9._-]*`, excluding reserved directory names `models` and `archives`).
  * `driver`: `LlamaCpp` | `WhisperCpp` | `StableDiffusionCpp` | `Strata` | `PythonVenv` | `Generic`.
  * `builder`: `cmake` | `cargo` | `make` | `release_binary` | `python_venv` | `alien` | `system_tool` | `none`.
  * Builder parameters: `repo` (HTTPS git URL), `rev` (pinned tag/commit SHA), `recursive` (`0`/`1`), `cmake` (flag array), `targets` (build targets), `cargo_flags`, `make_args`, `release_url` + `sha256` (for `release_binary`), `alien_module` (for `alien`), `binary` + `launch_template` (for `Generic`/`system_tool`), `venv_name` + `index_url` + `torch_pkgs` + `extra_pkgs` + `use_uv` (for `python_venv`), `archive_source`, and `env`. Single-config (`build/bin/<target>`) and multi-config CMake outputs (`build/bin/Release/<target>.exe`, `build/Release/<target>.exe` on Visual Studio / Xcode) resolve automatically.
* **`models`**: List of model catalog entries:
  * `id`: Unique `SafeId` used by `--models`, `stm run`, `stm rm`, and `run_model.pl`.
  * `tier`: Logical group used by `--tiers` (e.g., `sweetspot`, `fast`, `moe`, `strata`, `vision_ocr`, `image`, `rag`, `audio`, `encoders`, `tts_py`, `ocr_py`, `video`).
  * `kind`: `hf_gguf` | `hf_snapshot` | `sd_flux` | `sd_single` | `whisper` | `direct_url` | `generic`.
  * `source`: `huggingface` (default) | `theaidb` | `whisper` | `direct_url`.
  * `engine`: Optional explicit engine `id` override (otherwise inferred automatically from `kind` and `tier`).
  * Source & filter fields: `repo` (`org/name`), `rev` (default `main`), `model` (Whisper model name such as `large-v3-turbo` or `small.en-tdrz`, resolved from `ggerganov/whisper.cpp` or `akashmjn/tinydiarize-whisper.cpp`), `model_url` + `filename` + `sha256` (for single-file/direct HTTPS weights), `vae_url`/`vae_sha256`, `clip_l_url`/`clip_l_sha256`, `t5xxl_url`/`t5xxl_sha256` (for `sd_flux`), `files` (explicit file manifest array), `quant_regex`, `exclude_regex`, `default_quant`, `mmproj`, `flags`, and `license`.

### Runtime Engine Flags Used in `ai_config.yaml`

#### `llama-server` Flags (`hf_gguf` models)

| Flag | Meaning |
| :--- | :--- |
| `-ngl 99` | Offload up to 99 transformer layers to GPU (effectively all layers for standard models). |
| `-fa on` | Enable Flash Attention to lower VRAM usage and speed up long-context attention. |
| `-ctk q8_0` / `-ctv q8_0` | Quantize the Key (`K`) and Value (`V`) attention caches to 8-bit (`q8_0`), cutting KV-cache VRAM roughly in half with minimal quality loss. |
| `-c N` | Context window size in tokens (e.g., `16384`, `32768`). Larger values consume more VRAM. |
| `-ot ".ffn_.*_exps.=CPU"` | Tensor-override rule placing MoE routed expert FFN tensors on system RAM/CPU while keeping attention and shared layers on GPU. Remove on 24–32 GB+ GPUs. |
| `--embeddings --pooling cls` | Serve text embedding vectors via `/v1/embeddings` using CLS pooling (e.g., `bge-m3`). |
| `--reranking` | Serve document reranking scores via `/v1/rerank` (e.g., `bge-reranker-v2-m3`). |

#### `sd-cli` Flags (`sd_flux` / `sd_single` models)

| Flag | Meaning |
| :--- | :--- |
| `--cfg-scale N` | Classifier-Free Guidance scale (`1.0` for distilled FLUX.1-schnell, `7.0` for SDXL). |
| `--sampling-method NAME` | Diffusion sampler (`euler` for FLUX.1, `euler_a` for SDXL). |
| `--steps N` | Number of denoising steps (`4` for FLUX.1-schnell, `25` for SDXL). |
| `-H N -W N` | Output image height and width in pixels (default `1024 x 1024`). |
| `--clip-on-cpu` | Run CLIP/T5 text encoders on CPU RAM to save VRAM on 12 GB cards. Remove on 24 GB+ GPUs. |
| `--vae-tiling` | Decode the VAE in spatial tiles to prevent out-of-memory spikes at high resolution. |

---

## 4. Unified `stm` CLI Parameter Reference

Run `stm --help` or `stm <subcommand> --help` (or `--man`) at any time to view built-in CLI help.

### Global Options (Accepted Before or After Any Subcommand)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-c`, `--config FILE` | `ai_config.yaml` | Path to the v1 or v2 YAML configuration file. |
| `--dir PATH` | `~/local-ai` | Base installation directory (`$HOME/local-ai` on POSIX, `%USERPROFILE%\local-ai` on Windows) for engines, Python `venv`, `archives/`, `.installed_catalog.json`, and `run_model.pl`. |
| `--models-dir PATH` | `<--dir>/models` | Directory where downloaded model weights and `.verified_hashes.json` live (separate from `--dir` so engines can sit on NVMe while multi-TB weights live on NAS/RAID/HDD). |
| `--timeout SEC` | `120` | Network stall/request timeout in seconds (API calls clamp to `30`s when `> 60`s; download stall timeout clamps minimum `10`s). |
| `--trust-config` | off | Opt in to config-defined build script flags, sensitive `engines[].env` overrides, URL/VCS/local-path pip specs, and `system_tool` / path-qualified / out-of-tree `Generic` binaries (default-deny). |
| `--quiet` | off | Suppress non-essential progress and status messages. |
| `-h`, `--help`, `--man` | off | Display short usage, full help, or manual page. |

### Environment Variables

| Variable | Applies To | Description |
| :--- | :--- | :--- |
| `HF_TOKEN` | `pull`, `size`, `scan`, `verify`, `check-updates` | Optional Hugging Face Bearer token (`export HF_TOKEN=hf_...` on POSIX, `$env:HF_TOKEN="hf_..."` in PowerShell). Sent **exclusively** to `https://huggingface.co` via mode-`0600` temporary `curl -K` files (never exposed in `ps`/`cmdline` and stripped on cross-host redirects). Required for gated repos; increases API rate limits. |
| `HOST` | `stm run`, `run_model.pl` | Default bind address for `llama-server` / `strata-server` when `--host` is not passed (default: `127.0.0.1` loopback-only; set `HOST=0.0.0.0` explicitly for LAN access). |
| `PORT` | `stm run`, `run_model.pl` | Default listening port when `--port` is not passed (default: `8080`, validated `1`–`65535`). |
| `CUDA_VISIBLE_DEVICES` | `stm run`, `run_model.pl` | Comma-separated NVIDIA GPU device index(es) exposed to CUDA binaries (e.g., `0` or `0,1`). |
| `GGML_VK_VISIBLE_DEVICES` | `stm run`, `run_model.pl` | Comma-separated Vulkan device index(es) for Vulkan-compiled `llama.cpp` / `stable-diffusion.cpp`. |
| `HIP_VISIBLE_DEVICES` | `stm run`, `run_model.pl` | Comma-separated AMD GPU index(es) for ROCm/HIP binaries. |

---

### Subcommand Reference Tables

#### 4.1 `stm doctor` — Environment & Toolchain Diagnostics

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--json` | off | Emit structured JSON diagnostics (Perl version, OS/distro, CPU jobs, downloader mode, optional CPAN/`Alien::*` modules, resolved tool paths, GPU SDKs, and OS install hints). |

#### 4.2 `stm init` — Generate `ai_config.yaml` from Bundled Hardware Profiles

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--list-profiles` | off | List all 10 bundled hardware profiles and exit. |
| `--profile NAME` | `cpu-only` | Hardware profile to render (`pascal-12gb`, `volta-12gb`, `turing-16gb`, `ampere-24gb`, `ada-24gb`, `blackwell-32gb`, `apple-silicon`, `vulkan`, `rocm`, `cpu-only`). |
| `--catalog NAME` | `default` | Bundled starter model catalog name. |
| `-o`, `--out FILE` | `--config` (`ai_config.yaml`) | Destination YAML file path (written atomically). |
| `--dry-run` | off | Print rendered YAML to `STDOUT` without writing to disk. |

#### 4.3 `stm list` — Tabulate Configured or Installed Models

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--tiers LIST` | `all` | Comma-separated model tiers to list from `--config`. |
| `--models LIST` | *(empty)* | Comma-separated specific model IDs to list (overrides `--tiers`). |
| `--installed` | off | List locally installed models recorded in `<--dir>/.installed_catalog.json` (`ID`, `TYPE`, `ENGINE`, `PATH`). |

#### 4.4 `stm size` — Dry-Run File Count & Exact Byte Accounting

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--tiers LIST` | `all` | Comma-separated model tiers to measure via remote repository metadata / `HEAD` probes without downloading. |
| `--models LIST` | *(empty)* | Comma-separated specific model IDs to measure (overrides `--tiers`). |

#### 4.5 `stm build` — Compile or Install Configured Engines & Python `venv`

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--engines LIST` | *(all configured)* | Comma-separated engine IDs to build/install (e.g., `llama.cpp,strata`). |
| `--skip-build` | off | Skip native engines (`cmake`, `cargo`, `make`, `release_binary`, `alien`, `system_tool`). |
| `--skip-python` | off | Skip `python_venv` virtual environment provisioning. |
| `--jobs N` | auto-detected cores (fallback `4`) | Parallel compilation threads (`cmake --build -j N` / `cargo` / `make -j N`), detected via `NUMBER_OF_PROCESSORS`, `nproc`, `getconf`, or `sysctl`. |
| `--resume` | off | Skip engines that already have `.build_ok` / `.venv_ok` completion stamps. |
| `--verify` / `--no-verify` | `--verify` (on) | Require a pinned 64-hex `sha256` digest in `ai_config.yaml` for `release_binary` engines; pass `--no-verify` to explicitly allow unverified release artifacts. |
| `--archive` | off | Archive engine git source tarballs or release binaries into `<--dir>/archives/` with SHA256 entries in `engines_manifest.json`. |
| `--fail-fast` | off | Abort immediately on the first failed engine instead of attempting remaining engines. |

#### 4.6 `stm pull` — Non-Fatal Engine Provisioning + Parallel Resumable Weight Archival

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--tiers LIST` | `all` | Comma-separated model tiers to download and verify. |
| `--models LIST` | *(empty)* | Comma-separated specific model IDs to download and verify (overrides `--tiers`). |
| `--parallel N` | `1` | Concurrent `Proc::Background` download workers (clamped `>= 1`, and clamped `<= 32` on Windows due to the Win32 64-handle wait limit). |
| `--jobs N` | auto-detected cores | Parallel compiler threads for Stage 1 engine builds. |
| `--skip-build` | off | Skip Stage 1 native engine builds (combine with `--skip-python` for a pure weights-only archival pull with exit code `0`). |
| `--skip-python` | off | Skip Stage 2 Python `venv` setup (all `hf_snapshot` weights still download via `curl` / `HTTP::Tiny`). |
| `--skip-models` | off | Skip Stage 3 weight downloads (provision engines/Python only). |
| `--resume` | off | Skip already-built engines/venvs, resume partial `.part` files in place, and fast-skip unchanged verified files via `.verified_hashes.json`. |
| `--verify` / `--no-verify` | `--verify` (on) | Stream completed `.part` downloads through non-blocking chunked SHA256 verification against expected digests before atomic rename, caching `(size, mtime, ctime, ino, sha256)` in `<--models-dir>/.verified_hashes.json`. |
| `--progress` / `--no-progress` | auto (on if ANSI TTY) | Render live multi-line ANSI progress dashboard (overall + per-worker bars, `MB/s`, `VERIFY` state); auto-disabled when stdout is redirected. |
| `--retries N` | `5` | Maximum inline retry attempts per file with exponential backoff (base `5`s, capped at `60`s). |
| `--retry-passes N` | `2` | End-of-batch cooldown retry passes at reduced concurrency (max 2 workers; `0` disables). |
| `--retry-wait SEC` | `30` | Cooldown seconds before each end-of-batch retry pass. |
| `--archive-engines` | off | Archive engine source/release tarballs into `<--dir>/archives/` during Stage 1. |
| `--fail-fast` | off | Abort immediately on the first failed engine, model resolution, or file transfer. |

> **Non-fatal environment stages & exit codes:** Without `--fail-fast`, if an engine build or Python `venv` fails, `stm pull` warns, **still downloads and SHA256-verifies all selected model weights**, merges verified models into `<--dir>/.installed_catalog.json`, and exits `1` so automation knows an environment stage was incomplete (`130` on `SIGINT`, `143` on `SIGTERM`). Passing `--skip-build --skip-python` performs a clean weights-only pull exiting `0`.

#### 4.7 `stm verify` — Deep Uncached SHA256 Bit-Rot Audit (Online & Air-Gapped Offline)

`stm verify` intentionally **bypasses** `.verified_hashes.json` and streams every file on disk through `Digest::SHA` to catch silent storage corruption (`PASS`, `FAIL`, `MISSING`, `NO_HASH`), exiting `1` if any file fails or is missing.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--offline` | off | Air-gapped mode: verify `--models-dir` strictly against a local exported manifest JSON without network access. |
| `--manifest FILE` | `<--models-dir>/manifest.json` | Local manifest JSON path used when `--offline` is active. |
| `--public-key KEY` | *(optional)* | Ed25519 public key (`.pub.pem` file, PEM string, base64, or hex) used to cryptographically verify `<manifest>.sig` before trusting the offline manifest. When omitted and an adjacent `<manifest>.sig` file exists, a warning is emitted noting the signature was not verified. |
| `--strict` | off | Fail offline audit if unlisted extra files exist in `--models-dir` (when off, unlisted files are reported without failing). |
| `--source LIST` | `defaults.verify_sources` (`huggingface`) | Comma-separated online sources for cross-verification (e.g., `huggingface,theaidb`). |
| `--tiers LIST` | `all` | Comma-separated model tiers to audit online. |
| `--models LIST` | *(empty)* | Comma-separated specific model IDs to audit online (overrides `--tiers`). |

#### 4.8 `stm manifest` — Air-Gapped Manifest Export, Verification & Ed25519 Keygen

Takes a positional action: `stm manifest export` (default), `stm manifest verify`, or `stm manifest keygen`.

| Action & Flag | Default | Description |
| :--- | :--- | :--- |
| `export [-o\|--out FILE]` | `<--models-dir>/manifest.json` | Walk `--models-dir` (accepting a symlinked root while skipping symlinks inside it), compute/record SHA256 + byte sizes, and write `manifest.json` atomically. |
| `export --sign-key FILE` | *(optional)* | Sign the exported manifest with a `CryptX` Ed25519 private key (`.key.pem`), writing `<out>.sig`. |
| `verify [--manifest FILE]` | `<--models-dir>/manifest.json` | Audit `--models-dir` offline against the manifest (and verify `<manifest>.sig` when `--public-key` is supplied). |
| `verify --public-key KEY` | *(optional)* | Ed25519 public key (`.pub.pem`/PEM/base64/hex) required to validate `<manifest>.sig`. |
| `keygen [--key-prefix PFX]` | `stm-ed25519` | Generate an Ed25519 keypair: `<prefix>.key.pem` (mode `0600`) and `<prefix>.pub.pem` (mode `0644`), plus base64 public key printout. |

#### 4.9 `stm scan` — Multi-Source Permissive Model Discovery (`huggingface` & `theaidb`)

By default, `stm scan` skips gated repositories and enforces a built-in **13-license permissive SPDX allowlist** across `cardData.license` (resolving dual-license arrays intelligently), top-level `license`, and `license:<id>` tags:

`mit`, `apache-2.0`, `bsd-2-clause`, `bsd-3-clause`, `isc`, `cc0-1.0`, `cc-by-4.0`, `bsl-1.0`, `zlib`, `unlicense`, `wtfpl`, `cdla-permissive-1.0`, `cdla-permissive-2.0`

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--source NAME` | `huggingface` | Discovery registry: `huggingface` (`hf`) or `theaidb` (`https://theaidb.org/api/v1/`). |
| `--author ORG` | none | Author or organization to scan (repeatable, e.g., `--author Qwen --author answerdotai`). |
| `--search TERM` | none | Search substring query (repeatable, e.g., `--search GGUF --search Coding`). |
| `--filter TAG` | none | Hub/registry filter tag (repeatable, e.g., `--filter gguf`). |
| `--trending` | off | Query trending models endpoint (supported by `--source theaidb`). |
| `--limit N` | `50` | Maximum repositories returned per query. |
| `--sort FIELD` | `lastModified` | Result ordering: `lastModified`, `downloads`, `likes`, or `createdAt`. |
| `--match REGEX` | none | Only keep repository IDs (`org/repo`) matching this regex. |
| `--exclude REGEX` | none | Exclude repository IDs matching this regex (e.g., `(?i)(70b\|405b\|671b)`). |
| `--include-gated` | off | Include gated repositories requiring click-through approval (excluded by default). |
| `--permissive-only` / `--no-permissive-only` | `--permissive-only` (on) | Enforce the permissive SPDX license allowlist. |
| `--allow-any-license` | off | Shorthand alias for `--no-permissive-only`. |
| `--licenses LIST` | built-in 13 IDs | Comma-separated license IDs **replacing** the built-in allowlist (e.g., `mit,apache-2.0`). |
| `--add-license ID` | none | Add an extra lowercase license identifier to the allowlist (repeatable). |
| `--api-license-filter` | off | Also pass `license:<id>` filters directly in remote API query parameters. |
| `--inspect-files` | off | Inspect remote repository file trees to detect `.gguf` payloads accurately and compute exact sizes. |
| `--tier NAME` | `sweetspot` | Tier label assigned to generated YAML entries. |
| `--kind KIND` | `auto` | Generated model kind: `auto` (`hf_gguf` vs. `hf_snapshot`), `hf_gguf`, or `hf_snapshot`. |
| `--dry-run` | off | Preview candidates and generated YAML on `STDOUT` without writing `--out` or modifying `--config`. |
| `--out FILE` | off | Atomically write candidate YAML entries to a standalone review file (suppressed in `--dry-run`). |
| `--append` | off | Append new entries cleanly to `--config` under `<config>.lock` while preserving all YAML comments (suppressed in `--dry-run`). |

> **Operational notes for `stm scan`:**
> * Repeating both `--author` and `--search` executes each `author × search` pair as a separate API query; export `HF_TOKEN` when running wide Hugging Face scans.
> * Generated `hf_gguf` entries set `default_quant: '(?i)(?:UD-Q4_K_XL|Q4_K_M).*\.gguf$'` and inherit `defaults.quant_regex`; add a per-model `quant_regex` before running `stm pull` if you only want a single quantization file pulled.

#### 4.10 `stm check-updates` — Fast Remote vs. Local Catalog Diff

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--tiers LIST` | `all` | Comma-separated configured tiers to compare against remote repository file trees (honoring `quant_regex`, `exclude_regex`, and `mmproj`), flagging missing or byte-size-changed files. |
| `--models LIST` | *(empty)* | Comma-separated specific model IDs to check (overrides `--tiers`). |

#### 4.11 `stm run` — Shell-Free Local Model Execution

Usage: `stm run <model_id> [--quant PATTERN] [--host ADDR] [--port N] [--cli|--server] [--dry-run] [-- extra engine args...]`

| Argument / Flag | Default | Description |
| :--- | :--- | :--- |
| `<model_id>` | *(required)* | Installed model ID from `ai_config.yaml` / `.installed_catalog.json`. |
| `--quant PATTERN` | `default_quant` | Case-insensitive substring selecting an alternate downloaded `.gguf` (e.g., `Q8_0`, `Q6_K`, `UD-Q4_K_XL`). |
| `--host ADDR` | `$ENV{HOST}` or `127.0.0.1` | Bind address for server engines (`llama-server`, `strata-server`, `whisper-server`). |
| `--port N` | `$ENV{PORT}` or `8080` | Listening port (`1`–`65535`) for server engines. |
| `--cli` | off | Prefer CLI binary (`llama-cli`) over server mode where supported. |
| `--server` | off | Prefer server binary (`whisper-server`) over CLI mode where supported. |
| `--dry-run` | off | Print the resolved argument vector without executing the binary (for `PythonVenv` models, prints local snapshot directory and venv `python` path). |
| `[extra args...]` | *(empty)* | Remaining arguments are passed directly to the engine without `/bin/sh` or `cmd.exe` (e.g., `-c 32768`, `"a desert observatory" out.png --seed 42`). |

#### 4.12 `stm export-launcher` — Standalone Zero-Dependency `run_model.pl` Generator

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-o`, `--out FILE` | `<--dir>/run_model.pl` | Atomically generate a mode-`0755` standalone core-Perl `run_model.pl` wired to your resolved `llama-server`, `sd-cli`, `whisper-cli`, `strata-server`, Python `venv`, and `.installed_catalog.json` (`--help`, `<id>`, `--quant PATTERN`, `"prompt" [output.png]`, `HOST`, `PORT`, `CUDA_VISIBLE_DEVICES`, `GGML_VK_VISIBLE_DEVICES`, `HIP_VISIBLE_DEVICES`). |

#### 4.13 `stm remove` (Alias: `stm rm`) — Safe Two-Phase Model, Quant & Engine Removal

`stm remove` / `stm rm` never provides a destructive bare `--all` flag (and rejects `--tiers all`). By default, it previews planned deletions and prompts `[y/N]` on interactive TTYs, requiring `--yes` (`-y`) in non-interactive scripts. Disk files are unlinked *before* atomic state/YAML updates so cleanup succeeds even on `100%`-full (`ENOSPC`) volumes.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--models LIST` | *(empty)* | Comma-separated model IDs to remove (also works for unlisted model directories already removed from `ai_config.yaml`). |
| `--tiers LIST` | *(empty)* | Comma-separated explicit tier names to remove (`all` is rejected). |
| `--quant PATTERN` | *(empty)* | Prune only GGUF files matching `PATTERN` (case-insensitive) within `--models`/`--tiers`, removing all shards of a matched sharded set while protecting `mmproj` and `sd_flux` auxiliary weights (`ae.safetensors`, `clip_l.safetensors`, `t5xxl*.gguf`) and repairing `.installed_catalog.json` `default`. |
| `--keep-default-quant` | off | Prune all non-default GGUF quantizations within `--models`/`--tiers`, keeping every shard of the default quant plus `mmproj` and `sd_flux` auxiliary weights. |
| `--parts` | off | Remove incomplete `*.part` staging files globally under `--models-dir` (or scoped to `--models`/`--tiers`). |
| `--orphans` | off | Remove subdirectories in `--models-dir` absent from `ai_config.yaml` (refuses to run against an empty 0-model config; ignores `manifest.json` and dotfiles). |
| `--engines LIST` | *(empty)* | Comma-separated engine IDs (or `python-default`) to remove from `--dir` (handles read-only `0444` `.git` packfiles; refuses `alien` and `system_tool` deletion with external uninstall hints; guards shared `venv_name` across multiple Python engines). |
| `--build-only` | off | Remove only an engine's compiled build directory (`build/` for CMake, `target/` for Cargo, `.build_ok` stamp for in-place Make) while preserving the cloned source repository. |
| `--include-archives` | off | When removing `--engines`, also delete cached offline source/release tarballs in `<--dir>/archives/` and prune `engines_manifest.json` (preserved by default for offline rebuilds). |
| `--from-config` | off | Also excise removed whole models/engines from `ai_config.yaml`, preserving comments and LF/CRLF line endings and verifying semantic equivalence of all surviving entries before atomic write. |
| `--dry-run` | off | Print exact target paths, file counts, and bytes to reclaim without modifying disk, ledgers, or config. |
| `-y`, `--yes` | off | Skip interactive `[y/N]` confirmation prompt (required when `STDIN`/`STDOUT` is not a TTY). |

---

### End-to-End Workflows (POSIX Bash & Windows PowerShell)

#### POSIX (Linux, macOS, BSD, WSL2)

```bash
# 1. Diagnose host tools/GPUs and initialize ai_config.yaml from a hardware profile:
stm doctor
stm init --profile volta-12gb --out ai_config.yaml

# 2. Inspect catalog entries and check exact download sizes before pulling:
stm list --config ai_config.yaml
stm size --config ai_config.yaml --tiers sweetspot,encoders

# 3. Weights-only archival pull (no compiler, GPU SDK, or Python required):
stm pull --config ai_config.yaml \
    --models-dir /mnt/storage/ai-models \
    --tiers sweetspot,encoders \
    --skip-build --skip-python \
    --parallel 4

# 4. Full engine build + parallel weight download (engines on NVMe, weights on bulk storage):
stm pull --config ai_config.yaml \
    --dir ~/local-ai \
    --models-dir /mnt/storage/ai-models \
    --jobs 8 \
    --parallel 4

# 5. Discover permissive models on theaidb.org or Hugging Face & append preserving comments:
stm scan --source theaidb --search Qwen --limit 10 --dry-run
stm scan --source huggingface --author answerdotai --tier encoders --append

# 6. Export an Ed25519-signed manifest and run an air-gapped deep SHA256 audit:
stm manifest keygen --key-prefix archive-key
stm manifest export --models-dir /mnt/storage/ai-models \
    --out /mnt/storage/ai-models/manifest.json \
    --sign-key archive-key.key.pem
stm verify --offline --models-dir /mnt/storage/ai-models \
    --manifest /mnt/storage/ai-models/manifest.json \
    --public-key archive-key.pub.pem

# 7. Run local inference (loopback 127.0.0.1:8080 by default) or export standalone run_model.pl:
CUDA_VISIBLE_DEVICES=0 stm run qwen3-14b --quant Q8_0 -c 32768
GGML_VK_VISIBLE_DEVICES=0 stm run flux1-schnell "a desert observatory at dusk" out.png
stm export-launcher --dir ~/local-ai

# 8. Reclaim disk space safely (preview first with --dry-run):
stm rm --models qwen3-14b --keep-default-quant --dry-run
stm rm --parts --yes
```

#### Windows 11 (PowerShell)

```powershell
# 1. Diagnose host tools/GPUs and initialize ai_config.yaml from a hardware profile:
stm doctor
stm init --profile ada-24gb --out ai_config.yaml

# 2. Inspect catalog entries and check exact download sizes before pulling:
stm list --config ai_config.yaml
stm size --config ai_config.yaml --tiers sweetspot,encoders

# 3. Weights-only archival pull (Strawberry Perl + built-in curl.exe; no VS Build Tools needed):
stm pull --config ai_config.yaml `
    --models-dir D:\ai-models `
    --tiers sweetspot,encoders `
    --skip-build --skip-python `
    --parallel 4

# 4. Full engine build + parallel weight download (engines on NVMe, weights on D:\):
stm pull --config ai_config.yaml `
    --dir "$env:USERPROFILE\local-ai" `
    --models-dir D:\ai-models `
    --jobs 8 `
    --parallel 4

# 5. Discover permissive models on theaidb.org or Hugging Face & append preserving comments:
stm scan --source theaidb --search Qwen --limit 10 --dry-run
stm scan --source huggingface --author answerdotai --tier encoders --append

# 6. Export an Ed25519-signed manifest and run an air-gapped deep SHA256 audit:
stm manifest keygen --key-prefix archive-key
stm manifest export --models-dir D:\ai-models `
    --out D:\ai-models\manifest.json `
    --sign-key archive-key.key.pem
stm verify --offline --models-dir D:\ai-models `
    --manifest D:\ai-models\manifest.json `
    --public-key archive-key.pub.pem

# 7. Run local inference or export standalone run_model.pl:
$env:CUDA_VISIBLE_DEVICES = "0"
stm run qwen3-14b --quant Q8_0 -c 32768
$env:GGML_VK_VISIBLE_DEVICES = "0"
stm run flux1-schnell "a desert observatory at dusk" out.png
stm export-launcher --dir "$env:USERPROFILE\local-ai"

# 8. Reclaim disk space safely:
stm rm --models qwen3-14b --keep-default-quant --dry-run
stm rm --parts --yes
```

---

## 5. Recovery, Concurrency, Locking & Network Troubleshooting

`AI::SaveTheModels` is engineered to survive multi-terabyte pulls over flaky connections, sudden `Ctrl-C` interrupts, concurrent CLI invocations, and full disks without corrupting weights or JSON/YAML state:

* **Unified Resumable Worker Pool (`Proc::Background`):** GGUFs, sharded weights, FLUX/SDXL components, Whisper GGML files, and full `hf_snapshot` trees all download through `Transfer::Pool` (defaulting to `curl -C -` with HTTP 416 range-reset recovery, or pure-Perl streaming `HTTP::Tiny` fallback), bypassing `hf_xet`.
* **Two-Round Atomic `.part` Staging & Non-Blocking SHA256 Verification:** Downloads stage into `<dest>.part`. As each worker finishes downloading, the supervisor streams `<dest>.part` through `Digest::SHA` in non-blocking **8 MiB ticks** (`VERIFY` slot state) so sibling download workers and progress bars keep advancing smoothly while multi- tens-of-GB shards hash. If a pre-existing `.part` was corrupt, Round 2 resets and re-downloads cleanly from byte 0; all filehandles are explicitly closed prior to cross-platform `atomic_replace` (`Win32API::File::MoveFileEx` / rollback-safe swap on Windows, atomic `rename` on POSIX).
* **Layered Retries:** Transient HTTP/CDN errors retry inline with exponential backoff (`--retries 5`, capped at `60`s), followed by automatic end-of-batch cooldown passes (`--retry-wait 30`, `--retry-passes 2`) at capped concurrency (max 2 workers).
* **PID-Reentrant 3-Lock Hierarchy:** Concurrent mutations are serialized via non-blocking `O_NOFOLLOW` + `FD_CLOEXEC` `flock()` locks acquired in canonical path order across:
  1. `<--models-dir>/.stm.lock` (weight transfers, `.part` files, `.verified_hashes.json`)
  2. `<--dir>/.stm.base.lock` (engine builds, `archives/`, `.installed_catalog.json`, `run_model.pl`)
  3. `<config>.lock` (`stm scan --append` and `stm rm --from-config`)
  Lockfiles are PID-reentrant within the same process (preventing self-deadlock across nested `pull` -> `Pool::run` or `remove` -> `Loader::remove_entries` calls) and are never unlinked on release.
* **Fast Resume Ledger vs. Deep Bit-Rot Audit:** `<--models-dir>/.verified_hashes.json` records canonicalized `(size, mtime, ctime, ino, sha256)` stat fingerprints, reloading under lock and flushing periodically (~30s), on batch completion, and on `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGBREAK` so `--resume` skips verified files in milliseconds. `stm verify` bypasses the ledger completely to detect silent disk corruption online or `--offline`.
* **Incremental `.installed_catalog.json`:** Pulling additional tiers or retrying individual `--models` merges newly verified entries into `<--dir>/.installed_catalog.json` while preserving previously installed models and pruning deleted ones.

```bash
# Resume an interrupted full pull without rebuilding completed engines or re-hashing verified files:
stm pull --config ai_config.yaml --dir ~/local-ai --models-dir /mnt/storage/ai-models --resume --parallel 4

# Retry only specific models with longer timeouts and extra retries:
stm pull --config ai_config.yaml --models-dir /mnt/storage/ai-models \
    --skip-build --skip-python --resume --timeout 180 --retries 8 \
    --models qwen3-30b-moe,wan2.1-t2v-1.3b
```

On Windows (PowerShell):

```powershell
stm pull --config ai_config.yaml --dir "$env:USERPROFILE\local-ai" --models-dir D:\ai-models --resume --parallel 4

stm pull --config ai_config.yaml --models-dir D:\ai-models `
    --skip-build --skip-python --resume --timeout 180 --retries 8 `
    --models qwen3-30b-moe,wan2.1-t2v-1.3b
```

---

## 6. Programmatic Perl API

Every `stm` subcommand is a thin wrapper over `AI::SaveTheModels` (see `perldoc AI::SaveTheModels` for the complete constructor and method reference):

```perl
use v5.36;
use AI::SaveTheModels;

my $stm = AI::SaveTheModels->new(
    config_file  => 'ai_config.yaml',
    base_dir     => "$ENV{HOME}/local-ai",
    models_dir   => '/mnt/storage/ai-models',
    trust_config => 0,    # default-deny; set => 1 only for trusted configs
);

my $diag = $stm->doctor;
my $sz   = $stm->measure_size( tiers => ['sweetspot', 'rag'] );

my $pull = $stm->pull(
    models      => ['bge-m3'],
    skip_build  => 1,
    skip_python => 1,
    parallel    => 4,
);

my $manifest = $stm->export_manifest(
    '/mnt/storage/ai-models/manifest.json',
    sign_key => 'archive-key.key.pem',
);

my $audit = $stm->verify(
    offline    => 1,
    manifest   => '/mnt/storage/ai-models/manifest.json',
    public_key => 'archive-key.pub.pem',
);

my $plan = $stm->plan_remove( models => ['bge-m3'], keep_default_quant => 1 );
my $rm   = $stm->remove( plan => $plan );
```

---

## 7. Security Invariants

1. **Zero Shell Execution & CWD-Free Tool Resolution (`SEC-02`):** All external commands execute via list-form `IPC::Run3`, `Proc::Background`, or indirect-object `exec { $exe } $exe, @args`. `PATH` lookup ignores `.` and relative entries, and Windows `.bat`/`.cmd` shims (including trailing spaces/dots) are rejected so metacharacters can never trigger `cmd.exe` splitting.
2. **Default-Deny Untrusted Config Guardrails (`SEC-03`):** Unless `--trust-config` (or `trust_config => 1`) is explicitly set, `stm` blocks sensitive `engines[].env` overrides (`LD_*`, `DYLD_*`, `PATH`, `PERL*`, `PYTHON*`, `GIT_*`, `RUSTC*`, `CARGO_*`, `CMAKE_*`, `MAKE*`, `SSL_*`, `CURL_*`, proxies, `SHELL`, `BASH_ENV`, `ENV`, `IFS`), unsafe CMake/Cargo/Make flags, non-standard URL/VCS/local-path pip specs, and `system_tool` / path-qualified / out-of-tree `Generic` binaries. `git_sync` pins `-c protocol.allow=https`, verifies existing `origin` matches the configured repo, and terminates `git checkout --force <rev> --`.
3. **Supply-Chain & Archive Verification (`SEC-01`, `SEC-04`, `SEC-05`, `SEC-08`):** `release_binary` engines require a pinned 64-hex `sha256` digest by default (`--no-verify` overrides), strip `?query` and `#fragment` from `release_url`, and extract tarballs via streaming `Archive::Tar->iter` quotas (`10,000` files, `1 GiB`/entry, `4 GiB` total) rejecting links, FIFOs, devices, and sockets. Dynamic module loading is restricted strictly to `Alien::*` (no string `eval`), and relative `sources.theaidb.cache_dir` paths are anchored under user-owned `base_dir` where cached `verified_export.json` is trusted only when Ed25519 `.sig` verification succeeds (mode `0600`).
4. **HTTPS-Only, Scoped Credentials & Bounded HTTP (`SEC-09`, `SEC-17`):** Non-HTTPS URLs and downgrade redirects are rejected; RFC 3986 protocol-relative `//host/...` redirects resolve to `https://host/...` (rejecting `///...`), buffered non-streaming responses cap at `64 MiB`, deterministic `599` TLS/symlink/size errors are surfaced without retry, and `HF_TOKEN` (rejecting ASCII control bytes `[\x00-\x1f\x7f]`) is scoped exclusively to `https://huggingface.co` via mode-`0600` (`fchmod`) temporary `curl -K` files stripped across cross-domain redirects.
5. **Filesystem, Symlink & Deletion Hardening (`SEC-06`, `SEC-07`, `SEC-10`, `SEC-11`, `SEC-14`):** `Config::Profiles::share_dir` never falls back to CWD `./share`. Cross-platform checks reject `..` traversal, drive-letter injection, leading `-` option injection, reserved engine/venv names (`models`, `archives`), NTFS ADS colons (`:`), Win32 reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM1`–`9`, `LPT1`–`9`, superscript `¹²³`), trailing dots/spaces, and case-folded destination collisions. Atomic `O_NOFOLLOW` / `fchmod` opens protect state/staging files, and `Remover` uses single-pass anchored `lstat`-before-action deletion with POSIX `(dev, ino)` checks prior to `rmdir`.
6. **Manifest Integrity, Flag Isolation & Input Bounds (`SEC-12`, `SEC-13`, `SEC-15`, `SEC-16`, `SEC-18`):** Single-read manifest verification rejects symlink key/sig files, rejects empty `files: []` manifests unless `allow_empty => 1`, warns on unverified adjacent `.sig` files, and fails on unlisted files under `--strict`. `parse_model_flags` fails closed on unbalanced quotes and blocks `--host`/`--port` injection in catalog flags for server engines. Terminal output strips C0, C1 (`U+0080`–`U+009F`), and Unicode Bidi override/isolate characters; numeric ports/sizes accept ASCII `[0-9]` only and reject `NaN`/`Inf` (`FiniteNonNegNum`). `Config::Loader` enforces a `16 MiB` YAML size cap, `cyclic_refs => 'fatal'`, `duplicate_keys => 0`, depth `64`, and a `100,000`-node DAG expansion budget.
7. **Loopback Server Defaults:** Local inference servers bind to `127.0.0.1:8080` by default with validated `HOST` and `PORT` (`1`–`65535`).

---

## 8. Testing & Development

```bash
# Run unit & mocked integration test suite:
prove -lr t/

# Full Dist::Zilla release gate (compile + POD syntax + Perl::Critic + tests):
dzil test --release

# Build CPAN release tarball:
dzil build

# Opt-in live API smoke tests (Hugging Face & theaidb.org):
LIVE_TESTING=1 prove -lr t/live/
```

---

## 9. See Also & License

* [**SaveTheModels (CLI v1)**](https://github.com/chrisarg/SaveTheModels) — Minimal core-Perl + `YAML::Tiny` standalone scripts (`setup_ai.pl` & `scan_hf_models.pl`) and the companion essay [*"Printing the Weights"*](https://github.com/chrisarg/SaveTheModels/blob/main/docs/Article.md).
* [**theaidb.org**](https://theaidb.org) — Open-weight model index and Ed25519-signed catalog metadata registry integrated via `AI::SaveTheModels::Source::TheAIDB`.

Copyright 2026 Christos Argyropoulos.

Licensed under the **Apache License, Version 2.0**—see [LICENSE](./LICENSE) and [NOTICE](./NOTICE) for details. Third-party inference engines (`llama.cpp`, `whisper.cpp`, `stable-diffusion.cpp`, `Strata`), Python packages, and downloaded model weights remain subject to their respective upstream licenses.

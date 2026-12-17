use v5.36;
use Test2::V0;
use Path::Tiny qw(tempdir);

use AI::SaveTheModels::Config::Loader;

my $v1_yaml = <<'YAML';
# v1 SaveTheModels configuration fixture
defaults:
  quant_regex: '(?i)\.gguf$'
  exclude_regex: ''

infra:
  - name: llama.cpp
    repo: https://github.com/ggml-org/llama.cpp.git
    recursive: 0
    cmake:
      - -DGGML_CUDA=ON
      - -DCMAKE_CUDA_ARCHITECTURES=70
    targets:
      - llama-server
      - llama-cli

  - name: whisper.cpp
    repo: https://github.com/ggml-org/whisper.cpp.git
    recursive: 0
    cmake:
      - -DGGML_CUDA=ON
    targets: []

  - name: stable-diffusion.cpp
    repo: https://github.com/leejet/stable-diffusion.cpp.git
    recursive: 1
    cmake:
      - -DSD_VULKAN=ON
    targets: []

python:
  index_url: https://download.pytorch.org/whl/cu126
  torch_pkgs:
    - torch==2.14.0
    - torchvision==0.29.0
  extra_pkgs:
    - transformers
    - safetensors

models:
  - id: qwen3-14b
    tier: sweetspot
    kind: hf_gguf
    repo: unsloth/Qwen3-14B-GGUF
    default_quant: '(?i)(?:UD-Q4_K_XL|Q4_K_M)\.gguf$'
    flags: '-ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384'

  - id: flux1-schnell
    tier: image
    kind: sd_flux
    repo: unsloth/FLUX.1-schnell-GGUF
    default_quant: '(?i)Q4_K_M\.gguf$'
    vae_url: https://huggingface.co/ffxvs/vae-flux/resolve/main/ae.safetensors
    clip_l_url: https://huggingface.co/comfyanonymous/flux_text_encoders/resolve/main/clip_l.safetensors
    t5xxl_url: https://huggingface.co/city96/t5-v1_1-xxl-encoder-gguf/resolve/main/t5-v1_1-xxl-encoder-Q4_K_M.gguf
    flags: '--cfg-scale 1.0 --steps 4'

  - id: sdxl-base
    tier: image
    kind: sd_single
    model_url: https://huggingface.co/stabilityai/stable-diffusion-xl-base-1.0/resolve/main/sd_xl_base_1.0.safetensors
    filename: sd_xl_base_1.0.safetensors

  - id: whisper-v3-turbo
    tier: audio
    kind: whisper
    model: large-v3-turbo

  - id: qwen4-35b-a3b-strata
    tier: strata
    kind: hf_snapshot
    repo: strata-engine/Qwen4-35B-A3B-Strata

  - id: biobert-v1.1
    tier: encoders
    kind: hf_snapshot
    repo: dmis-lab/biobert-v1.1
YAML

subtest 'Load v1 YAML fixture and normalize into v2 schema' => sub {
    my $schema = AI::SaveTheModels::Config::Loader->load_string($v1_yaml);
    is( $schema->schema_version, 1, 'detects v1 schema version' );
    is( scalar( @{ $schema->engines } ), 4, 'maps 3 infra + 1 python into 4 engines' );

    my $llama = $schema->engine_by_id('llama.cpp');
    ok( $llama, 'llama.cpp engine present' );
    is( $llama->driver,  'LlamaCpp', 'inferred LlamaCpp driver' );
    is( $llama->builder, 'cmake',    'default cmake builder' );

    my $sd = $schema->engine_by_id('stable-diffusion.cpp');
    is( $sd->driver,    'StableDiffusionCpp', 'inferred StableDiffusionCpp driver' );
    is( $sd->recursive, 1,                    'preserved recursive flag' );

    my $py = $schema->engine_by_id('python-default');
    ok( $py, 'python mapping translated to python-default engine' );
    is( $py->driver,    'PythonVenv', 'PythonVenv driver' );
    is( $py->builder,   'python_venv', 'python_venv builder' );
    is( $py->index_url, 'https://download.pytorch.org/whl/cu126', 'preserved index_url' );

    is( scalar( @{ $schema->models } ), 6, 'all 6 models loaded' );
    is( $schema->model_by_id('qwen3-14b')->source, 'huggingface', 'hf_gguf -> huggingface' );
    is( $schema->model_by_id('sdxl-base')->source, 'direct_url',  'sd_single -> direct_url' );
    is( $schema->model_by_id('whisper-v3-turbo')->source, 'whisper', 'whisper -> whisper' );
    is( $schema->model_by_id('qwen4-35b-a3b-strata')->effective_engine, 'strata', 'strata tier binds to strata engine' );

    my $known = $schema->known_repos;
    ok( $known->{'unsloth/qwen3-14b-gguf'}, 'indexes direct repo slug' );
    ok( $known->{'ffxvs/vae-flux'},         'indexes auxiliary vae_url HF repo' );
    ok( $known->{'stabilityai/stable-diffusion-xl-base-1.0'}, 'indexes model_url HF repo' );

    my $tier_sel = $schema->select_models( tiers => ['image'] );
    is( [ map { $_->id } @$tier_sel ], [ 'flux1-schnell', 'sdxl-base' ], 'tier filtering works' );

    my $id_sel = $schema->select_models( tiers => ['image'], models => ['biobert-v1.1'] );
    is( [ map { $_->id } @$id_sel ], ['biobert-v1.1'], 'models overrides tiers' );
};

subtest 'Comment-preserving append_models' => sub {
    my $tmp = tempdir();
    my $cfg = $tmp->child('ai_config.yaml');
    $cfg->spew_utf8($v1_yaml);

    my $added = AI::SaveTheModels::Config::Loader->append_models(
        "$cfg",
        [
            {
                id            => 'new-model-7b',
                tier          => 'fast',
                kind          => 'hf_gguf',
                repo          => 'example/New-Model-7B-GGUF',
                license       => 'apache-2.0',
                default_quant => '(?i)Q4_K_M\.gguf$',
                flags         => '-ngl 99 -fa on',
            },
        ],
    );
    is( $added, 1, 'appended 1 model' );

    my $after = $cfg->slurp_utf8;
    like( $after, qr/# v1 SaveTheModels configuration fixture/, 'preserved original comments' );
    like( $after, qr/# license: apache-2\.0/, 'emitted sanitized license comment' );

    my $reloaded = AI::SaveTheModels::Config::Loader->load_file("$cfg");
    is( scalar( @{ $reloaded->models } ), 7, 'reloaded config contains appended model' );
    ok( $reloaded->model_by_id('new-model-7b'), 'new model parsed cleanly' );

    # Refuse append when models is not the final top-level key
    my $bad_order = $tmp->child('bad_order.yaml');
    $bad_order->spew_utf8("models:\n  - id: a\n    kind: whisper\n    model: tiny\npython:\n  extra_pkgs: []\n");
    like(
        dies {
            AI::SaveTheModels::Config::Loader->append_models(
                "$bad_order", [ { id => 'b', kind => 'whisper', model => 'base' } ]
            );
        },
        qr/expected 'models'/,
        'refuses append if models is not last top-level key'
    );
};

done_testing;

use v5.36;
use Test2::V0;

use AI::SaveTheModels::Config::Loader;
use AI::SaveTheModels::Config::Profiles;

subtest 'All 10 bundled hardware profiles load and validate cleanly' => sub {
    my $profiles = AI::SaveTheModels::Config::Profiles->list_profiles;
    is(
        $profiles,
        [
            'ada-24gb',
            'ampere-24gb',
            'apple-silicon',
            'blackwell-32gb',
            'cpu-only',
            'pascal-12gb',
            'rocm',
            'turing-16gb',
            'volta-12gb',
            'vulkan',
        ],
        'all 10 expected hardware profiles are bundled'
    );

    for my $p (@$profiles) {
        my $yaml   = AI::SaveTheModels::Config::Profiles->render_init_config( profile => $p );
        my $schema = AI::SaveTheModels::Config::Loader->load_string($yaml);
        is( $schema->schema_version, 2, "profile $p emits schema_version 2" );
        ok( $schema->engine_by_id('llama.cpp'),            "profile $p has llama.cpp" );
        ok( $schema->engine_by_id('whisper.cpp'),          "profile $p has whisper.cpp" );
        ok( $schema->engine_by_id('stable-diffusion.cpp'), "profile $p has stable-diffusion.cpp" );
        ok( $schema->engine_by_id('strata'),               "profile $p has strata" );
        ok( $schema->engine_by_id('python-default'),       "profile $p has python-default" );
        ok( scalar( @{ $schema->models } ) >= 10,          "profile $p includes starter catalog" );
    }
};

subtest 'v2 custom engines (Alien, Generic, ReleaseBinary, Cargo)' => sub {
    my $v2_yaml = <<'YAML';
schema_version: 2
defaults:
  archive_engines: true
  verify_sources: [huggingface, theaidb]
engines:
  - id: alien-llama
    driver: LlamaCpp
    builder: alien
    alien_module: Alien::LlamaCpp
  - id: custom-tool
    driver: Generic
    builder: release_binary
    release_url: https://github.com/example/tool/releases/download/v1.0/tool.tar.gz
    sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    binary: tool-cli
    launch_template: ['{binary}', '--model', '{model_path}', '{flags}', '{extra_args}']
  - id: rust-engine
    driver: Generic
    builder: cargo
    repo: https://github.com/example/rust-engine.git
    cargo_flags: ['--locked']
models:
  - id: custom-model
    tier: custom
    kind: generic
    source: direct_url
    engine: custom-tool
    model_url: https://example.com/weights.bin
    filename: weights.bin
YAML

    my $schema = AI::SaveTheModels::Config::Loader->load_string($v2_yaml);
    is( $schema->schema_version, 2, 'v2 schema version' );
    my $alien = $schema->engine_by_id('alien-llama');
    is( $alien->builder,      'alien',           'alien builder parsed' );
    is( $alien->alien_module, 'Alien::LlamaCpp', 'alien_module parsed' );

    my $custom = $schema->engine_by_id('custom-tool');
    is( $custom->builder, 'release_binary', 'release_binary builder parsed' );
    is( $custom->binary,  'tool-cli',       'custom binary parsed' );
    is( scalar( @{ $custom->launch_template } ), 5, 'launch_template parsed' );

    my $rust = $schema->engine_by_id('rust-engine');
    is( $rust->builder, 'cargo', 'cargo builder parsed' );
    is( $rust->archive_source, 1, 'inherits archive_engines default' );
};

done_testing;

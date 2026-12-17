use v5.36;
use Test2::V0;
use Digest::SHA qw(sha256_hex);
use IPC::Run3 qw(run3);
use JSON::MaybeXS qw(encode_json);
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels;
use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Platform qw(is_win);

my $tmp        = tempdir();
my $base_dir   = $tmp->child('local-ai');
my $models_dir = $tmp->child('models');
my $cfg_path   = $tmp->child('ai_config.yaml');
my $stm_bin    = path(__FILE__)->parent->parent->child('bin/stm');
my $lib_dir    = path(__FILE__)->parent->parent->child('lib');

sub run_stm (@args) {
    my ( $out, $err ) = ( '', '' );
    run3( [ $^X, "-I$lib_dir", "$stm_bin", @args ], \undef, \$out, \$err );
    return ( $? >> 8, $out, $err );
}

subtest 'stm init, doctor, list, manifest, verify --offline, export-launcher via CLI' => sub {
    my ( $rc, $out, $err ) = run_stm( 'init', '--list-profiles' );
    is( $rc, 0, 'stm init --list-profiles exits 0' ) or diag($err);
    like( $out, qr/volta-12gb/,   'lists volta-12gb' );
    like( $out, qr/apple-silicon/, 'lists apple-silicon' );

    ( $rc, $out, $err ) = run_stm( 'init', '--profile', 'volta-12gb', '--out', "$cfg_path" );
    is( $rc, 0, 'stm init --profile volta-12gb exits 0' ) or diag($err);
    ok( $cfg_path->is_file, 'created ai_config.yaml' );

    ( $rc, $out, $err ) = run_stm( 'doctor', '--json' );
    is( $rc, 0, 'stm doctor --json exits 0' ) or diag($err);
    like( $out, qr/"perl_version"/, 'doctor JSON includes perl_version' );
    like( $out, qr/"install_hints"/, 'doctor JSON includes install_hints' );

    ( $rc, $out, $err ) = run_stm( 'list', '--config', "$cfg_path", '--tiers', 'rag' );
    is( $rc, 0, 'stm list exits 0' ) or diag($err);
    like( $out, qr/bge-m3/, 'lists bge-m3 in rag tier' );

    # Seed a local model file and test manifest keygen/export + verify --offline
    my $wfile = $models_dir->child('bge-m3/bge-m3-Q8_0.gguf');
    $wfile->parent->mkpath;
    $wfile->spew_raw('EMBEDDING_WEIGHTS_BYTES');

    my $key_prefix = $tmp->child('testkey');
    ( $rc, $out, $err ) = run_stm( 'manifest', 'keygen', '--key-prefix', "$key_prefix" );
    is( $rc, 0, 'stm manifest keygen exits 0' ) or diag($err);
    ok( path("$key_prefix.key.pem")->is_file, 'created private key' );
    ok( path("$key_prefix.pub.pem")->is_file, 'created public key' );

    my $mf = $tmp->child('manifest.json');
    ( $rc, $out, $err ) = run_stm(
        'manifest', 'export',
        '--models-dir', "$models_dir",
        '--out',        "$mf",
        '--sign-key',   "$key_prefix.key.pem",
    );
    is( $rc, 0, 'stm manifest export --sign-key exits 0' ) or diag($err);
    ok( $mf->is_file, 'exported manifest.json' );
    ok( path("$mf.sig")->is_file, 'exported manifest.json.sig' );

    ( $rc, $out, $err ) = run_stm(
        'verify', '--offline',
        '--models-dir', "$models_dir",
        '--manifest',   "$mf",
        '--public-key', "$key_prefix.pub.pem",
    );
    is( $rc, 0, 'stm verify --offline exits 0 on valid signed archive' ) or diag($err);
    like( $out, qr/PASS=1 FAIL=0/, 'verified 1 PASS 0 FAIL' );

    # Corrupt 1 byte and confirm non-zero exit code
    $wfile->spew_raw('EMBEDDING_WEIGHTS_BYTEZ');
    ( $rc, $out, $err ) = run_stm(
        'verify', '--offline',
        '--models-dir', "$models_dir",
        '--manifest',   "$mf",
    );
    is( $rc, 1, 'stm verify --offline exits 1 on bit-rot' );
    like( $out, qr/FAIL=1/, 'reports FAIL=1' );

    # Export standalone launcher
    my $launcher = $base_dir->child('run_model.pl');
    ( $rc, $out, $err ) = run_stm(
        'export-launcher',
        '--config', "$cfg_path",
        '--dir',    "$base_dir",
        '--out',    "$launcher",
    );
    is( $rc, 0, 'stm export-launcher exits 0' ) or diag($err);
    ok( $launcher->is_file, 'exported run_model.pl' );
};

subtest 'Facade pull non-fatal Stage 1/2, scan, size, check-updates, and run --dry-run' => sub {
    my $payload = 'MODEL_WEIGHT_DATA_XYZ';
    my $sha     = sha256_hex($payload);

    my $mock_ua = bless {}, 'MockFacadeUA';
    {
        no strict 'refs';
        *{'MockFacadeUA::request'} = sub ( $self, $method, $url, $opts ) {
            if ( $url =~ m{/tree/main} ) {
                return {
                    success => 1,
                    status  => 200,
                    headers => {},
                    content => encode_json(
                        [
                            {
                                type => 'file',
                                path => 'demo-Q4_K_M.gguf',
                                size => 10,
                                lfs  => { size => length($payload), oid => $sha },
                            }
                        ]
                    ),
                };
            }
            if ( $url =~ m{/resolve/main/demo-Q4_K_M\.gguf} ) {
                my $resp = { success => 1, status => 200, headers => {}, content => '' };
                if ( my $cb = $opts->{data_callback} ) {
                    $cb->( $payload, $resp );
                }
                else {
                    $resp->{content} = $payload;
                }
                return $resp;
            }
            if ( $url =~ m{theaidb\.org/api/v1/search} ) {
                return {
                    success => 1,
                    status  => 200,
                    headers => {},
                    content => encode_json(
                        { results => [ { repo_id => 'org/New-Open-GGUF', license => 'mit', tags => ['gguf'] } ] }
                    ),
                };
            }
            return { success => 0, status => 404, reason => 'Not Found', headers => {}, content => '' };
        };
    }

    my $mini_cfg = $tmp->child('mini.yaml');
    $mini_cfg->spew_utf8(<<'YAML');
schema_version: 2
engines:
  - id: broken-engine
    driver: Generic
    builder: system_tool
    binary: definitely-nonexistent-binary-xyz-999
  - id: llama.cpp
    driver: LlamaCpp
    builder: none
models:
  - id: demo-llm
    tier: sweetspot
    kind: hf_gguf
    repo: org/Demo-GGUF
    default_quant: '(?i)Q4_K_M\.gguf$'
    flags: '-ngl 99'
YAML

    my $http = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
    my $dl   = AI::SaveTheModels::Downloader::HTTPTiny->new( http => $http );
    my $mdir = $tmp->child('facade-models');
    my $bdir = $tmp->child('facade-base');

    my $app = AI::SaveTheModels->new(
        config_file => "$mini_cfg",
        base_dir    => "$bdir",
        models_dir  => "$mdir",
        http        => $http,
        downloader  => $dl,
        quiet       => 1,
    );

    # Size accounting
    my $sz = $app->measure_size( models => ['demo-llm'] );
    is( $sz->{total_files}, 1,                'measure_size found 1 file' );
    is( $sz->{total_bytes}, length($payload), 'measure_size exact byte count' );

    # Non-fatal engine failure still downloads & verifies weights, exits 1
    my $pull_nf = $app->pull(
        models       => ['demo-llm'],
        skip_build   => 0,
        skip_python  => 1,
        backoff_base => 0,
        retry_passes => 0,
        progress     => 0,
    );
    is( $pull_nf->{exit_code}, 1, 'non-fatal env failure returns exit_code 1' );
    ok( exists $pull_nf->{failed_env}{'broken-engine'}, 'recorded failed engine' );
    ok( !%{ $pull_nf->{failed_models} }, 'weight download still succeeded despite engine failure' );
    ok( $mdir->child('demo-llm/demo-Q4_K_M.gguf')->is_file, 'verified weight promoted to disk' );

    # Weights-only pull with --skip-build --skip-python returns clean exit 0
    my $pull_ok = $app->pull(
        models       => ['demo-llm'],
        skip_build   => 1,
        skip_python  => 1,
        backoff_base => 0,
        retry_passes => 0,
        progress     => 0,
    );
    is( $pull_ok->{exit_code}, 0, 'weights-only pull exits 0' );

    # check_updates reports zero changes now that weight is on disk
    my $upd = $app->check_updates( models => ['demo-llm'] );
    is( scalar( @{ $upd->{updates} } ), 0, 'check_updates sees clean up-to-date local weights' );

    # scan against theaidb
    my $scan = $app->scan( source => 'theaidb', searches => ['Open'], dry_run => 1 );
    is( scalar( @{ $scan->{candidates} } ), 1, 'scan discovered 1 candidate from theaidb' );

    # run_model dry_run with fake llama-server binary
    my $fake_llama = $bdir->child('llama.cpp/build/bin/llama-server');
    $fake_llama->parent->mkpath;
    $fake_llama->spew_raw("#!/bin/sh\nexit 0\n");
    chmod 0755, "$fake_llama" unless is_win();

    my $run = $app->run_model( 'demo-llm', dry_run => 1, port => 8099 );
    ok( $run->{dry_run}, 'run_model dry_run succeeded' );
    is( $run->{command}[0], "$fake_llama", 'resolved llama-server executable' );
    ok( ( grep { $_ eq '8099' } @{ $run->{command} } ), 'passed overridden port 8099' );
};

done_testing;

use v5.36;
use Test2::V0;
use Archive::Tar;
use Digest::SHA qw(sha256_hex);
use IPC::Run3 qw(run3);
use JSON::MaybeXS qw(decode_json encode_json);
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels;
use AI::SaveTheModels::Config::EngineSpec;
use AI::SaveTheModels::Config::Loader;
use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::Engine::Registry;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Integrity::Manifest;
use AI::SaveTheModels::Platform qw(can_fork is_win with_locks);

my $stm_bin = path(__FILE__)->parent->parent->child('bin/stm');
my $lib_dir = path(__FILE__)->parent->parent->child('lib');

sub run_stm (@args) {
    my ( $out, $err ) = ( '', '' );
    run3( [ $^X, "-I$lib_dir", "$stm_bin", @args ], \undef, \$out, \$err );
    return ( $? >> 8, $out, $err );
}

subtest 'PID-reentrant with_locks and cross-process contention' => sub {
    my $tmp = tempdir();
    my $l1  = $tmp->child('a.lock')->stringify;
    my $l2  = $tmp->child('b.lock')->stringify;

    my $inner_ran = 0;
    my $val = with_locks(
        [ $l2, $l1 ],
        sub {
            # Nested re-entrant acquisition in same PID must succeed without self-deadlock
            return with_locks(
                [$l1],
                sub {
                    $inner_ran = 1;
                    if ( can_fork() ) {
                        my $pid = fork();
                        if ( defined $pid && $pid == 0 ) {
                            local $@;
                            my $ok = eval {
                                with_locks( [$l1], sub { 1 } );
                                1;
                            };
                            POSIX::_exit( $ok ? 1 : 0 );
                        }
                        elsif ( defined $pid ) {
                            waitpid( $pid, 0 );
                            is( $? >> 8, 0, 'separate child process blocked by held lock' );
                        }
                    }
                    return 42;
                }
            );
        }
    );
    is( $inner_ran, 1,  'nested re-entrant with_locks executed' );
    is( $val,       42, 'with_locks preserved return value' );

    # After outer release, re-acquisition succeeds cleanly
    my $after = with_locks( [ $l1, $l2 ], sub { 'ok' } );
    is( $after, 'ok', 'locks released cleanly after outer scope' );
};

subtest 'Reserved engine/venv names and path traversal rejected by SafeEngineId' => sub {
    for my $bad ( 'models', 'archives', 'MODELS', '../escape', '-bad' ) {
        like(
            dies { AI::SaveTheModels::Config::EngineSpec->new( id => $bad ) },
            qr/Unsafe|reserved/i,
            "rejects EngineSpec id='$bad'"
        );
        like(
            dies { AI::SaveTheModels::Config::EngineSpec->new( id => 'py', builder => 'python_venv', venv_name => $bad ) },
            qr/Unsafe|reserved/i,
            "rejects EngineSpec venv_name='$bad'"
        );
    }
};

subtest 'Ledger canonicalization, prefix boundary safety, and symlinked Manifest root' => sub {
    my $tmp  = tempdir();
    my $real = $tmp->child('real_models');
    $real->child('m1')->mkpath;
    $real->child('m10')->mkpath;

    my $f1  = $real->child('m1/a.gguf');
    my $f10 = $real->child('m10/b.gguf');
    $f1->spew_raw('AAA');
    $f10->spew_raw('BBB');
    my $s1  = sha256_hex('AAA');
    my $s10 = sha256_hex('BBB');

    my $led = AI::SaveTheModels::Integrity::Ledger->new(
        ledger_path => $real->child('.verified_hashes.json')->stringify
    );
    # Record with redundant double slash, verify lookup works with canonical path
    $led->record( "$real//m1//a.gguf", $s1 );
    $led->record( "$f10", $s10 );
    ok( $led->is_cached_verified( "$f1", $s1 ), 'canonicalized lookup matches double-slash record' );

    # Pruning prefix 'm1' must NOT prune sibling 'm10'!
    $led->prune_prefix( $real->child('m1')->stringify );
    ok( !$led->is_cached_verified( "$f1",  $s1 ),  'm1 pruned from ledger' );
    ok( $led->is_cached_verified( "$f10", $s10 ), 'sibling m10 preserved (strict directory boundary)' );

    if ( !is_win() ) {
        my $sym_root = $tmp->child('sym_models');
        symlink( "$real", "$sym_root" ) or die "symlink: $!";
        my $inside_link = $real->child('m10/sneaky_link.gguf');
        symlink( "$f1", "$inside_link" ) or die "symlink: $!";

        my $mf = $tmp->child('manifest.json');
        my $exported = AI::SaveTheModels::Integrity::Manifest->export_dir( "$sym_root", "$mf" );
        is( $exported->{file_count}, 2, 'Manifest::export_dir accepts symlinked root while skipping symlinks inside it' );
    }
};

subtest 'Sharded GGUFs, sd_flux aux protection, catalog default repair, and --keep-default-quant' => sub {
    my $tmp        = tempdir();
    my $base_dir   = $tmp->child('base');
    my $models_dir = $tmp->child('models');
    my $cfg        = $tmp->child('ai_config.yaml');
    $base_dir->mkpath;
    $models_dir->mkpath;

    $cfg->spew_utf8(<<'YAML');
schema_version: 2
models:
  - id: sharded-llm
    tier: sweetspot
    kind: hf_gguf
    repo: org/Sharded-GGUF
    default_quant: '(?i)Q4_K_M.*\.gguf$'
    mmproj: '(?i)mmproj.*\.gguf$'
  - id: flux1
    tier: image
    kind: sd_flux
    repo: org/Flux-GGUF
    default_quant: '(?i)Q4_K_M\.gguf$'
YAML

    # Seed sharded Q4_K_M (2 shards) + Q8_0 + BF16 + mmproj
    my $sdir = $models_dir->child('sharded-llm');
    $sdir->mkpath;
    my $q4_1 = $sdir->child('model-Q4_K_M-00001-of-00002.gguf');
    my $q4_2 = $sdir->child('model-Q4_K_M-00002-of-00002.gguf');
    my $q8   = $sdir->child('model-Q8_0.gguf');
    my $bf16 = $sdir->child('model-BF16.gguf');
    my $mm   = $sdir->child('mmproj-F16.gguf');
    $_->spew_raw('WEIGHT_BYTES_1234') for ( $q4_1, $q4_2, $q8, $bf16, $mm );

    # Seed sd_flux with Q4_K_M unet + Q8_0 unet + t5xxl-Q4_K_M.gguf + ae.safetensors + clip_l.safetensors
    my $fdir = $models_dir->child('flux1');
    $fdir->mkpath;
    my $fq4   = $fdir->child('flux1-Q4_K_M.gguf');
    my $fq8   = $fdir->child('flux1-Q8_0.gguf');
    my $ft5   = $fdir->child('t5xxl-Q4_K_M.gguf');
    my $fvae  = $fdir->child('ae.safetensors');
    my $fclip = $fdir->child('clip_l.safetensors');
    $_->spew_raw('FLUX_BYTES_1234') for ( $fq4, $fq8, $ft5, $fvae, $fclip );

    my $app = AI::SaveTheModels->new(
        config_file => "$cfg",
        base_dir    => "$base_dir",
        models_dir  => "$models_dir",
        quiet       => 1,
    );

    my $led = AI::SaveTheModels::Integrity::Ledger->new(
        ledger_path => $models_dir->child('.verified_hashes.json')->stringify
    );
    for my $f ( $q4_1, $q4_2, $q8, $bf16, $mm, $fq4, $fq8, $ft5, $fvae, $fclip ) {
        $led->record( "$f", sha256_hex( $f->slurp_raw ) );
    }
    $led->flush;

    $app->installed_catalog->merge_and_save(
        {
            'sharded-llm' => {
                type    => 'llm',
                dir     => "$sdir",
                default => "$q4_1",
                mmproj  => "$mm",
                tier    => 'sweetspot',
            },
            'flux1' => {
                type    => 'sd_flux',
                dir     => "$fdir",
                default => "$fq4",
                vae     => "$fvae",
                clip_l  => "$fclip",
                t5xxl   => "$ft5",
                tier    => 'image',
            },
        }
    );

    # 1. --keep-default-quant on sharded-llm must keep BOTH shards of Q4_K_M + mmproj, removing Q8_0 and BF16!
    my $res1 = $app->remove( models => ['sharded-llm'], keep_default_quant => 1 );
    ok( $res1->{ok}, '--keep-default-quant succeeded' );
    ok( $q4_1->is_file && $q4_2->is_file, 'kept ALL shards of default Q4_K_M quant' );
    ok( $mm->is_file, 'kept mmproj file' );
    ok( !$q8->exists && !$bf16->exists, 'removed Q8_0 and BF16 quants' );

    $led->reload;
    ok( !$led->get_entry("$q8"),   'pruned Q8_0 from .verified_hashes.json' );
    ok( $led->get_entry("$q4_1"),  'retained Q4_K_M shard 1 in .verified_hashes.json' );

    # 2. --quant Q4_K_M on flux1 must remove flux1-Q4_K_M.gguf, PROTECT t5xxl-Q4_K_M.gguf/vae/clip_l,
    #    and repair catalog default to flux1-Q8_0.gguf!
    my $res2 = $app->remove( models => ['flux1'], quant => 'Q4_K_M' );
    ok( $res2->{ok}, '--quant Q4_K_M on flux1 succeeded' );
    ok( !$fq4->exists, 'removed primary flux1-Q4_K_M.gguf' );
    ok( $ft5->is_file && $fvae->is_file && $fclip->is_file, 'protected t5xxl-Q4_K_M.gguf, vae, and clip_l' );
    ok( $fq8->is_file, 'retained flux1-Q8_0.gguf' );

    my $cat_after = $app->installed_catalog->load;
    is(
        File::Spec->canonpath( $cat_after->{flux1}{default} ),
        File::Spec->canonpath("$fq8"),
        'repaired .installed_catalog.json default to remaining flux1-Q8_0.gguf'
    );
};

subtest 'Parts, orphans, unlisted models, engines (build-only, read-only .git, archives, alien/system, shared venv)' => sub {
    my $tmp        = tempdir();
    my $base_dir   = $tmp->child('base');
    my $models_dir = $tmp->child('models');
    my $cfg        = $tmp->child('ai_config.yaml');
    $base_dir->mkpath;
    $models_dir->mkpath;

    $cfg->spew_utf8(<<'YAML');
schema_version: 2
engines:
  - id: llama.cpp
    driver: LlamaCpp
    builder: cmake
    repo: https://github.com/ggml-org/llama.cpp.git
  - id: alien-eng
    driver: LlamaCpp
    builder: alien
    alien_module: Alien::MockLlama
  - id: sys-eng
    driver: Generic
    builder: system_tool
    binary: curl
  - id: py-a
    driver: PythonVenv
    builder: python_venv
    venv_name: shared_venv
  - id: py-b
    driver: PythonVenv
    builder: python_venv
    venv_name: shared_venv
models:
  - id: keep-me
    tier: sweetspot
    kind: hf_gguf
    repo: org/Keep-GGUF
YAML

    # Seed keep-me + orphan-model + unlisted-model + .part files + manifest.json + run_model.pl
    $models_dir->child('keep-me')->mkpath;
    $models_dir->child('keep-me/a.gguf')->spew_raw('KEEP');
    $models_dir->child('keep-me/b.gguf.part')->spew_raw('PARTIAL');
    $models_dir->child('orphan-1')->mkpath;
    $models_dir->child('orphan-1/old.gguf')->spew_raw('ORPHAN');
    $models_dir->child('unlisted-old')->mkpath;
    $models_dir->child('unlisted-old/w.bin')->spew_raw('UNLISTED');
    $models_dir->child('manifest.json')->spew_raw('{"manifest_version":1,"files":[]}');
    $base_dir->child('run_model.pl')->spew_raw("#!/usr/bin/env perl\n");

    # Seed llama.cpp with build/ AND read-only 0444 .git/objects/pack/pack-1.pack + archive tarball
    my $pack = $base_dir->child('llama.cpp/.git/objects/pack/pack-1.pack');
    $pack->parent->mkpath;
    $pack->spew_raw('GIT_PACK_READONLY');
    chmod oct('0444'), "$pack";
    $base_dir->child('llama.cpp/build/bin')->mkpath;
    $base_dir->child('llama.cpp/build/bin/llama-server')->spew_raw('BIN');

    my $arch_dir = $base_dir->child('archives');
    $arch_dir->mkpath;
    $arch_dir->child('llama.cpp-source.tar.gz')->spew_raw('TARBALL');
    $arch_dir->child('engines_manifest.json')->spew_raw(
        encode_json( { 'llama.cpp' => { file => 'llama.cpp-source.tar.gz', sha256 => 'a' x 64 } } )
    );

    $base_dir->child('shared_venv/bin')->mkpath;
    $base_dir->child('shared_venv/bin/python')->spew_raw('PY');

    my $app = AI::SaveTheModels->new(
        config_file => "$cfg",
        base_dir    => "$base_dir",
        models_dir  => "$models_dir",
        quiet       => 1,
    );

    # --parts cleans only *.part
    my $rp = $app->remove( parts => 1 );
    ok( $rp->{ok}, '--parts succeeded' );
    ok( !$models_dir->child('keep-me/b.gguf.part')->exists, 'removed .part file' );
    ok( $models_dir->child('keep-me/a.gguf')->is_file, 'preserved completed .gguf' );

    # Unlisted model removal works even when absent from ai_config.yaml
    my $ru = $app->remove( models => ['unlisted-old'] );
    ok( $ru->{ok}, 'removed unlisted model directory' );
    ok( !$models_dir->child('unlisted-old')->exists, 'unlisted-old removed from disk' );

    # --orphans removes orphan-1 while keeping keep-me and manifest.json, and emits stale warnings
    my $ro = $app->remove( orphans => 1 );
    ok( $ro->{ok}, '--orphans succeeded' );
    ok( !$models_dir->child('orphan-1')->exists, 'orphan-1 removed' );
    ok( $models_dir->child('keep-me/a.gguf')->is_file, 'configured keep-me untouched' );
    ok( $models_dir->child('manifest.json')->is_file, 'manifest.json not treated as orphan' );
    ok( ( grep { /run_model\.pl/ } @{ $ro->{warnings} } ), 'warned about stale run_model.pl' );
    ok( ( grep { /manifest\.json/ } @{ $ro->{warnings} } ), 'warned about stale manifest.json' );

    # --engines llama.cpp --build-only removes build/ only, keeps .git
    my $rb = $app->remove( engines => ['llama.cpp'], build_only => 1 );
    ok( $rb->{ok}, '--build-only succeeded' );
    ok( !$base_dir->child('llama.cpp/build')->exists, 'removed llama.cpp/build' );
    ok( $pack->is_file, 'kept llama.cpp git clone' );

    # Full --engines llama.cpp removes read-only .git packfile while PRESERVING archives/!
    my $re = $app->remove( engines => ['llama.cpp'] );
    ok( $re->{ok}, 'full engine removal succeeded (including 0444 git packfile)' );
    ok( !$base_dir->child('llama.cpp')->exists, 'llama.cpp directory deleted' );
    ok( $arch_dir->child('llama.cpp-source.tar.gz')->is_file, 'preserved offline archive by default' );

    # Now --include-archives removes the archive + engines_manifest.json key
    my $rea = $app->remove( engines => ['llama.cpp'], include_archives => 1 );
    ok( $rea->{ok}, '--include-archives succeeded' );
    ok( !$arch_dir->child('llama.cpp-source.tar.gz')->exists, 'deleted engine archive tarball' );
    my $em = decode_json( $arch_dir->child('engines_manifest.json')->slurp_raw );
    ok( !exists $em->{'llama.cpp'}, 'pruned llama.cpp from engines_manifest.json' );

    # Alien & system_tool refuse deletion with external notices
    my $pe = $app->plan_remove( engines => [ 'alien-eng', 'sys-eng' ] );
    is( scalar( @{ $pe->{items} } ), 0, 'zero filesystem deletions planned for alien/system_tool' );
    is( scalar( @{ $pe->{external_notices} } ), 2, 'emitted 2 external management notices' );

    # Shared venv_name refuses single-engine deletion, succeeds when both specified
    like(
        dies { $app->plan_remove( engines => ['py-a'] ) },
        qr/shared with configured engine 'py-b'/,
        'refuses deleting shared venv when another engine still uses it'
    );
    my $rv = $app->remove( engines => [ 'py-a', 'py-b' ] );
    ok( $rv->{ok} && !$base_dir->child('shared_venv')->exists, 'deletes shared venv when all sharing engines are targeted' );
};

subtest 'ReleaseBinary reuses preserved archive on reinstall without network download' => sub {
    my $tmp      = tempdir();
    my $base_dir = $tmp->child('base');
    $base_dir->mkpath;

    my $tar_file = $tmp->child('tool.tar.gz');
    my $tar      = Archive::Tar->new;
    $tar->add_data( 'mytool', "#!/bin/sh\nexit 0\n", { mode => oct('0755') } );
    $tar->write( "$tar_file", COMPRESS_GZIP );
    my $tar_bytes = $tar_file->slurp_raw;
    my $tar_sha   = sha256_hex($tar_bytes);

    my $dl_calls = 0;
    my $mock_ua  = bless {}, 'MockReuseUA';
    {
        no strict 'refs';
        *{'MockReuseUA::request'} = sub ( $self, $method, $url, $opts ) {
            $dl_calls++;
            my $resp = { success => 1, status => 200, headers => {}, content => '' };
            if ( my $cb = $opts->{data_callback} ) { $cb->( $tar_bytes, $resp ); }
            return $resp;
        };
    }

    my $http = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
    my $dl   = AI::SaveTheModels::Downloader::HTTPTiny->new( http => $http );
    my $reg  = AI::SaveTheModels::Engine::Registry->new( downloader => $dl );
    my $spec = AI::SaveTheModels::Config::EngineSpec->new(
        id          => 'mytool',
        driver      => 'Generic',
        builder     => 'release_binary',
        release_url => 'https://example.org/releases/tool.tar.gz',
        sha256      => $tar_sha,
        binary      => 'mytool',
    );

    $reg->install_engine( $spec, "$base_dir" );
    is( $dl_calls, 1, 'downloaded archive on initial install' );

    my $remover = AI::SaveTheModels::Remover->new(
        base_dir   => "$base_dir",
        models_dir => $tmp->child('models')->stringify,
    );
    $remover->execute( $remover->plan( engines => ['mytool'] ) );
    ok( !$base_dir->child('mytool')->exists, 'removed active mytool installation' );
    ok( $base_dir->child('archives/mytool-tool.tar.gz')->is_file, 'preserved verified archive' );

    # Reinstall -> should verify cached archive and perform ZERO HTTP calls!
    $reg->install_engine( $spec, "$base_dir" );
    is( $dl_calls, 1, 'reinstall reused preserved archive with 0 network calls' );
    ok( $base_dir->child('mytool/bin/mytool')->is_file, 're-extracted mytool binary cleanly' );
};

subtest 'Comment-preserving --from-config (CRLF, empty models: [] + re-append, cache clear) & CLI UX' => sub {
    my $tmp        = tempdir();
    my $no_exist_m = $tmp->child('does-not-exist-models');
    my $no_exist_b = $tmp->child('does-not-exist-base');
    my $cfg        = $tmp->child('ai_config.yaml');

    # Write CRLF YAML with comments and non-first id key order
    my $crlf_yaml = join(
        "\r\n",
        '# Top header comment',
        'schema_version: 2',
        'engines:',
        '  - id: llama.cpp',
        '    driver: LlamaCpp',
        '    builder: cmake',
        '    repo: https://github.com/ggml-org/llama.cpp.git',
        '',
        '# Models banner comment',
        'models:',
        '  # --- tier one ---',
        '  # license: apache-2.0',
        '  - tier: sweetspot',
        '    id: first-model',
        '    kind: hf_gguf',
        '    repo: org/First-GGUF',
        '',
        '  # license: mit',
        '  - id: second-model',
        '    tier: fast',
        '    kind: hf_gguf',
        '    repo: org/Second-GGUF',
        '',
    );
    $cfg->spew_raw($crlf_yaml);

    # 1. Pure no-op on non-existent dirs must NOT create directories or .stm.lock!
    my ( $rc, $out, $err ) = run_stm(
        'rm',
        '--config',     "$cfg",
        '--dir',        "$no_exist_b",
        '--models-dir', "$no_exist_m",
        '--models',     'nonexistent-model',
        '--yes',
    );
    is( $rc, 0, 'idempotent no-op exits 0' ) or diag($err);
    ok( !$no_exist_m->exists && !$no_exist_b->exists, 'no-op did NOT create missing directories or lockfiles' );

    # 2. Seed model dir, test --dry-run and non-TTY refusal without --yes
    my $mdir = $tmp->child('models');
    my $bdir = $tmp->child('base');
    $mdir->child('first-model')->mkpath;
    $mdir->child('first-model/w.gguf')->spew_raw('DATA');

    ( $rc, $out, $err ) = run_stm(
        'remove',
        '--config',     "$cfg",
        '--dir',        "$bdir",
        '--models-dir', "$mdir",
        '--models',     'first-model',
        '--dry-run',
    );
    is( $rc, 0, '--dry-run exits 0' );
    ok( $mdir->child('first-model/w.gguf')->is_file, '--dry-run left files untouched' );

    # Non-TTY without --yes refuses destructive deletion with exit 2
    my $in_empty = '';
    run3(
        [ $^X, "-I$lib_dir", "$stm_bin", 'rm', '--config', "$cfg", '--dir', "$bdir", '--models-dir', "$mdir", '--models', 'first-model' ],
        \$in_empty, \$out, \$err
    );
    is( $? >> 8, 2, 'non-TTY without --yes exits 2 safely' );
    ok( $mdir->child('first-model/w.gguf')->is_file, 'files untouched when --yes omitted on non-TTY' );

    # 3. Execute removal + --from-config via programmatic API and verify schema cache invalidation
    my $app = AI::SaveTheModels->new(
        config_file => "$cfg",
        base_dir    => "$bdir",
        models_dir  => "$mdir",
        quiet       => 1,
    );
    is( scalar( @{ $app->list_models } ), 2, '2 models before --from-config removal' );

    my $r1 = $app->remove( models => ['first-model'], from_config => 1 );
    ok( $r1->{ok}, 'removed first-model from disk and config' );
    ok( !$mdir->child('first-model')->exists, 'first-model dir deleted' );
    is( scalar( @{ $app->list_models } ), 1, 'in-memory schema cache automatically invalidated (1 model left)' );

    my $raw_after_1 = $cfg->slurp_raw;
    like( $raw_after_1, qr/\r\n/, 'preserved CRLF line endings' );
    like( $raw_after_1, qr/# Top header comment/, 'preserved top comment' );
    like( $raw_after_1, qr/# --- tier one ---/, 'preserved section banner comment' );
    unlike( $raw_after_1, qr/license: apache-2\.0/, 'removed attached # license comment for first-model' );
    like( $raw_after_1, qr/second-model/, 'kept second-model intact' );

    # 4. Remove the LAST remaining model -> emits `models: []`, and subsequent append_models still works!
    my $r2 = $app->remove( models => ['second-model'], from_config => 1 );
    ok( $r2->{ok}, 'removed final model from config' );
    is( scalar( @{ $app->list_models } ), 0, '0 models in schema after emptying models:' );
    like( $cfg->slurp_raw, qr/^models: \[\]/m, 'emitted valid models: [] when all models excised' );

    AI::SaveTheModels::Config::Loader->append_models(
        "$cfg",
        [ { id => 'appended-back', tier => 'fast', kind => 'hf_gguf', repo => 'org/Back-GGUF' } ]
    );
    my $reloaded = AI::SaveTheModels::Config::Loader->load_file("$cfg");
    is( [ map { $_->id } @{ $reloaded->models } ], ['appended-back'], 'append_models works cleanly after models: []' );
};

done_testing;

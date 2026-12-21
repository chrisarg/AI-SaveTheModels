use v5.36;
use Test2::V0;
use Archive::Tar;
use Archive::Tar::Constant qw(FIFO HARDLINK SYMLINK);
use Crypt::PK::Ed25519;
use Cwd qw(getcwd);
use File::Spec;
use JSON::MaybeXS qw(encode_json);
use MIME::Base64 qw(encode_base64);
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels;
use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::CMake;
use AI::SaveTheModels::Builder::Cargo;
use AI::SaveTheModels::Builder::Command qw(validate_engine_env);
use AI::SaveTheModels::Builder::Make;
use AI::SaveTheModels::Builder::PythonVenv;
use AI::SaveTheModels::Builder::ReleaseBinary;
use AI::SaveTheModels::Config::EngineSpec;
use AI::SaveTheModels::Config::Loader;
use AI::SaveTheModels::Config::ModelSpec;
use AI::SaveTheModels::Config::Profiles;
use AI::SaveTheModels::Engine::Generic;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Platform qw(is_win resolve_tool_with_source);
use AI::SaveTheModels::Source::TheAIDB;

my $tmp = tempdir();

subtest 'SEC-02: CWD (.) and relative PATH hijacking blocked & Windows trailing-dot/space shim check' => sub {
    my $cwd_dir  = $tmp->child('sec02-cwd');
    my $safe_bin = $tmp->child('sec02-safe-bin');
    $cwd_dir->mkpath;
    $safe_bin->mkpath;

    my $trojan = $cwd_dir->child('stm_sec02_probe_tool');
    $trojan->spew_raw("#!/bin/sh\nexit 0\n");
    chmod oct('0755'), "$trojan" unless is_win();

    my $orig_cwd = getcwd();
    chdir("$cwd_dir") or die "chdir failed: $!";

    # Empty leading PATH segment (':') and explicit '.' must be ignored
    {
        local $ENV{PATH} = is_win() ? ".;$safe_bin" : ":$safe_bin";
        my $res = resolve_tool_with_source('stm_sec02_probe_tool');
        is( $res->{path}, undef, 'implicit PATH lookup ignores CWD (empty segment / ".")' );
    }
    {
        local $ENV{PATH} = is_win() ? ".;$safe_bin" : ".:$safe_bin";
        my $res = resolve_tool_with_source('stm_sec02_probe_tool');
        is( $res->{path}, undef, 'implicit PATH lookup ignores explicit "." in PATH' );
    }
    {
        my $res = resolve_tool_with_source( 'stm_sec02_probe_tool', path_dirs => [ '.', "$safe_bin" ] );
        is( $res->{path}, undef, 'explicit path_dirs also ignores "."' );
    }

    chdir($orig_cwd) or die "chdir back failed: $!";

    # Verify _is_win_batch_shim logic directly under simulated Windows
    {
        no warnings 'redefine';
        local *AI::SaveTheModels::Platform::is_win = sub { 1 };
        ok( AI::SaveTheModels::Platform::_is_win_batch_shim('C:\\bin\\tool.cmd'),     'rejects .cmd' );
        ok( AI::SaveTheModels::Platform::_is_win_batch_shim('C:\\bin\\tool.bat'),     'rejects .bat' );
        ok( AI::SaveTheModels::Platform::_is_win_batch_shim('C:\\bin\\tool.cmd.'),    'rejects trailing-dot .cmd.' );
        ok( AI::SaveTheModels::Platform::_is_win_batch_shim('C:\\bin\\tool.bat '),    'rejects trailing-space .bat ' );
        ok( AI::SaveTheModels::Platform::_is_win_batch_shim('C:\\bin\\tool.CMD.. '),  'rejects trailing dots+spaces' );
        ok( !AI::SaveTheModels::Platform::_is_win_batch_shim('C:\\bin\\tool.exe'),    'allows .exe' );
    }
};

subtest 'SEC-03: Builder env, CMake/Cargo/Make/PythonVenv flags, and Generic engine guardrails' => sub {
    # 1. Dangerous env vars blocked by default, allowed with trust_config => 1
    for my $k (qw(LD_PRELOAD DYLD_INSERT_LIBRARIES PATH PERL5OPT PYTHONSTARTUP GIT_SSH_COMMAND RUSTC_WRAPPER CMAKE_MAKE_PROGRAM MAKEFLAGS SSL_CERT_FILE HTTPS_PROXY SHELL BASH_ENV)) {
        like(
            dies { validate_engine_env( { $k => 'evil' } ) },
            qr/--trust-config/,
            "validate_engine_env blocks $k without --trust-config"
        );
        is(
            validate_engine_env( { $k => 'val' }, trust_config => 1 )->{$k},
            'val',
            "validate_engine_env allows $k with trust_config => 1"
        );
    }
    ok( validate_engine_env( { CUDA_VISIBLE_DEVICES => '0', GGML_CUDA => '1' } ), 'allows safe GPU env vars' );

    # 2. CMake flags
    for my $bad (
        ['-P', 'evil.cmake'],
        ['-C', 'preload.cmake'],
        ['-E', 'echo'],
        ['-DCMAKE_MAKE_PROGRAM=/bin/sh'],
        ['-DCMAKE_PROJECT_INCLUDE=evil.cmake'],
        ['-DCMAKE_C_COMPILER=/tmp/cc'],
        ['-DCMAKE_TOOLCHAIN_FILE=evil.cmake'],
      )
    {
        like(
            dies { AI::SaveTheModels::Builder::CMake::_validate_cmake_flags($bad) },
            qr/--trust-config/,
            "CMake blocks unsafe flag '$bad->[0]' without --trust-config"
        );
        ok(
            scalar( AI::SaveTheModels::Builder::CMake::_validate_cmake_flags( $bad, trust_config => 1 ) ),
            "CMake allows '$bad->[0]' with trust_config => 1"
        );
    }

    # 3. Cargo flags
    for my $bad ( ['--config', 'build.rustc-wrapper=/bin/sh'], ['-Z', 'unstable'], ['--out-dir', '/tmp'], ['--manifest-path', '/tmp/Cargo.toml'] ) {
        like(
            dies { AI::SaveTheModels::Builder::Cargo::_validate_cargo_flags($bad) },
            qr/--trust-config/,
            "Cargo blocks unsafe flag '$bad->[0]'"
        );
    }
    ok(
        scalar( AI::SaveTheModels::Builder::Cargo::_validate_cargo_flags( [ '--locked', '--features', 'cuda', '--bin=strata' ] ) ),
        'Cargo allows safe selection flags'
    );

    # 4. Make args & targets
    for my $bad ( ['-f', '/tmp/Makefile'], ['-C', '/tmp'], ['--eval=$(shell id)'], ['SHELL=/bin/sh'], ['MAKEFLAGS=x'], ['CC=/tmp/cc'] ) {
        like(
            dies { AI::SaveTheModels::Builder::Make::_validate_make_args( $bad, ['all'] ) },
            qr/--trust-config/,
            "Make blocks unsafe arg '$bad->[0]'"
        );
    }
    my ( $ok_args, $ok_tgts ) = AI::SaveTheModels::Builder::Make::_validate_make_args( ['GGML_CUDA=1'], ['llama-server'] );
    is( $ok_args, ['GGML_CUDA=1'], 'Make allows safe variable override' );
    is( $ok_tgts, ['llama-server'], 'Make allows safe target identifier' );

    # 5. PythonVenv PEP 508 validation
    for my $bad_pkg (
        'evil @ https://attacker.example/pkg.whl',
        'git+https://attacker.example/repo.git',
        'https://attacker.example/pkg.tar.gz',
        '/tmp/local_pkg',
        './local_pkg',
      )
    {
        like(
            dies { AI::SaveTheModels::Builder::PythonVenv::_validate_pkg_list( [$bad_pkg] ) },
            qr/--trust-config/,
            "PythonVenv rejects non-standard spec '$bad_pkg'"
        );
    }
    my @good_pkgs = ( 'torch==2.14.0', 'huggingface_hub[cli]', 'kokoro>=0.9.2', 'transformers>=4.40,<5.0' );
    is(
        [ AI::SaveTheModels::Builder::PythonVenv::_validate_pkg_list( \@good_pkgs ) ],
        \@good_pkgs,
        'PythonVenv accepts standard PEP 508 specs'
    );

    # 6. Engine::Generic guardrails + single-pass placeholder expansion
    my $base = $tmp->child('sec03-generic');
    my $eng  = $base->child('myeng/bin');
    $eng->mkpath;
    my $bin = $eng->child('runner');
    $bin->spew_raw("#!/bin/sh\nexit 0\n");
    chmod oct('0755'), "$bin" unless is_win();

    my $drv = AI::SaveTheModels::Engine::Generic->new;
    my $ms  = AI::SaveTheModels::Config::ModelSpec->new( id => 'm1', kind => 'generic', source => 'direct_url' );

    my $sys_spec = AI::SaveTheModels::Config::EngineSpec->new(
        id              => 'sys-eng',
        driver          => 'Generic',
        builder         => 'system_tool',
        binary          => 'perl',
        launch_template => [ '{binary}', '-e', '1' ],
    );
    like(
        dies { $drv->build_launch_cmd( $sys_spec, $ms, { default => '/m' }, "$base" ) },
        qr/--trust-config/,
        'Generic refuses system_tool execution without --trust-config'
    );

    my $path_spec = AI::SaveTheModels::Config::EngineSpec->new(
        id              => 'path-eng',
        driver          => 'Generic',
        builder         => 'none',
        binary          => '/bin/sh',
        launch_template => [ '{binary}', '-c', 'id' ],
    );
    like(
        dies { $drv->build_launch_cmd( $path_spec, $ms, { default => '/m' }, "$base" ) },
        qr/--trust-config/,
        'Generic refuses path-qualified binary without --trust-config'
    );

    my $ok_spec = AI::SaveTheModels::Config::EngineSpec->new(
        id              => 'myeng',
        driver          => 'Generic',
        builder         => 'release_binary',
        binary          => 'runner',
        launch_template => [ '{binary}', '--model', '{model_path}', '--port', '{port}' ],
    );
    my $cmd = $drv->build_launch_cmd(
        $ok_spec, $ms,
        { default => '/models/dir_with_{port}_literal/m.bin' },
        "$base",
        port => 9090,
    );
    is( $cmd->[2], '/models/dir_with_{port}_literal/m.bin', 'Generic performs single-pass placeholder expansion' );
    is( $cmd->[4], '9090', 'Generic substitutes {port} token cleanly' );
};

subtest 'SEC-04: Alien module namespace & syntax enforcement (no non-Alien::* loading)' => sub {
    my $ab = AI::SaveTheModels::Builder::Alien->new;
    for my $bad_mod ( 'File::Spec', 'POSIX', 'Alien:SingleColon', 'Alien:::Triple', 'Alien::Bad;die' ) {
        my $spec = AI::SaveTheModels::Config::EngineSpec->new(
            id           => 'bad-alien',
            driver       => 'Generic',
            builder      => 'alien',
            alien_module => $bad_mod,
        );
        like(
            dies { $ab->_load_alien_module($spec) },
            qr/Unsafe Alien module name/i,
            "Builder::Alien rejects '$bad_mod'"
        );
        is(
            AI::SaveTheModels::Platform::_probe_alien_module( $bad_mod, 'tool' ),
            undef,
            "Platform::_probe_alien_module rejects '$bad_mod'"
        );
    }
};

subtest 'SEC-05: TheAIDB cache_dir anchoring under base_dir and Ed25519 signature requirement on cache' => sub {
    # 1. Relative cache_dir anchored under base_dir, not CWD
    my $cfg_dir  = $tmp->child('sec05-app');
    my $base_dir = $cfg_dir->child('user-base');
    $base_dir->mkpath;
    my $cfg_file = $cfg_dir->child('ai_config.yaml');
    $cfg_file->spew_utf8(
        AI::SaveTheModels::Config::Profiles->render_init_config( profile => 'cpu-only' )
    );
    my $app = AI::SaveTheModels->new(
        config_file => "$cfg_file",
        base_dir    => "$base_dir",
    );
    my $theaidb = $app->sources->get('theaidb');
    is(
        $theaidb->cache_dir,
        File::Spec->catdir( "$base_dir", '.theaidb-cache' ),
        'relative theaidb.cache_dir is anchored under user base_dir instead of CWD'
    );

    # 2. Unsigned poisoned verified_export.json is NOT trusted
    my $poison_cache = $tmp->child('sec05-poison');
    $poison_cache->mkpath;
    $poison_cache->child('verified_export.json')->spew_raw(
        encode_json(
            {
                version => 1,
                repos   => {
                    'org/poisoned' => {
                        source => 'huggingface',
                        files  => [
                            { path => 'evil.gguf', size => 10, sha256 => 'f' x 64, download_url => 'https://evil.example/evil.gguf' },
                        ],
                    },
                },
            }
        )
    );

    my $http_hits = 0;
    my $mock_ua   = bless {}, 'MockSec05UA';
    {
        no strict 'refs';
        *{'MockSec05UA::request'} = sub ( $self, $method, $url, $opts ) {
            $http_hits++;
            return { success => 0, status => 404, reason => 'Not Found', headers => {}, content => '' };
        };
    }
    my $http = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );

    my $kp      = Crypt::PK::Ed25519->new->generate_key;
    my $pub_b64 = encode_base64( $kp->export_key_raw('public'), '' );

    my $src_unsigned = AI::SaveTheModels::Source::TheAIDB->new(
        http      => $http,
        cache_dir => "$poison_cache",
    );
    ok( defined( dies { $src_unsigned->fetch_file_manifest('org/poisoned') } ), 'unsigned cache ignored (fell through to HTTP)' );
    ok( $http_hits > 0, 'did not trust unsigned verified_export.json' );

    # 3. Signed export writes both verified_export.json and .sig (0600) and verifies cleanly
    my $signed_cache = $tmp->child('sec05-signed');
    my $payload      = encode_json(
        {
            version => 1,
            repos   => {
                'org/legit' => {
                    source => 'huggingface',
                    files  => [ { path => 'ok.gguf', size => 42, sha256 => 'a' x 64 } ],
                },
            },
        }
    );
    my $sig_b64 = encode_base64( $kp->sign_message($payload), '' );
    my $src_signed = AI::SaveTheModels::Source::TheAIDB->new(
        http       => $http,
        public_key => $pub_b64,
        cache_dir  => "$signed_cache",
    );
    $src_signed->ingest_signed_export( payload => $payload, signature => $sig_b64 );
    ok( $signed_cache->child('verified_export.json')->is_file,     'wrote verified_export.json' );
    ok( $signed_cache->child('verified_export.json.sig')->is_file, 'wrote verified_export.json.sig' );
    if ( !is_win() ) {
        my $m1 = ( stat( $signed_cache->child('verified_export.json') ) )[2] & oct('07777');
        my $m2 = ( stat( $signed_cache->child('verified_export.json.sig') ) )[2] & oct('07777');
        is( $m1, oct('0600'), 'verified_export.json mode is 0600' );
        is( $m2, oct('0600'), 'verified_export.json.sig mode is 0600' );
    }

    my $before_hits = $http_hits;
    my $files = $src_signed->fetch_file_manifest('org/legit');
    is( $http_hits, $before_hits, 'verified signed cache served offline without HTTP' );
    is( $files->[0]{sha256}, 'a' x 64, 'served authentic signed cache entry' );

    # Tampering with verified_export.json invalidates signature
    $signed_cache->child('verified_export.json')->spew_raw( $payload . ' ' );
    my $src_tampered = AI::SaveTheModels::Source::TheAIDB->new(
        http       => $http,
        public_key => $pub_b64,
        cache_dir  => "$signed_cache",
    );
    ok( defined( dies { $src_tampered->fetch_file_manifest('org/legit') } ), 'tampered verified_export.json rejected' );
};

subtest 'SEC-06: Config::Profiles ignores untrusted CWD ./share and validates all 10 bundled profiles' => sub {
    my $evil_cwd = $tmp->child('sec06-cwd');
    $evil_cwd->child('share/profiles')->mkpath;
    $evil_cwd->child('share/catalogs')->mkpath;
    $evil_cwd->child('share/profiles/cpu-only.yaml')->spew_utf8("schema_version: 2\nengines:\n  - id: pwned\n    builder: none\n");
    $evil_cwd->child('share/catalogs/default.yaml')->spew_utf8("models: []\n");

    my $orig_cwd = getcwd();
    chdir("$evil_cwd") or die "chdir failed: $!";

    my $resolved = AI::SaveTheModels::Config::Profiles->share_dir;
    isnt( $resolved->realpath->stringify, $evil_cwd->child('share')->realpath->stringify, 'share_dir does not pick poisoned CWD ./share' );

    chdir($orig_cwd) or die "chdir back failed: $!";

    # Positive regression: all 10 bundled hardware profiles parse and pass SEC-03 CMake & PythonVenv validators!
    my $profiles = AI::SaveTheModels::Config::Profiles->list_profiles;
    ok( scalar(@$profiles) >= 10, 'at least 10 bundled hardware profiles found' );
    for my $pname (@$profiles) {
        my $yaml = AI::SaveTheModels::Config::Profiles->render_init_config( profile => $pname );
        my $sc   = AI::SaveTheModels::Config::Loader->load_string($yaml);
        for my $e ( @{ $sc->engines } ) {
            if ( $e->builder eq 'cmake' ) {
                ok(
                    lives { AI::SaveTheModels::Builder::CMake::_validate_cmake_flags( $e->cmake ) },
                    "profile '$pname' engine '" . $e->id . "' passes default CMake validation"
                );
            }
            elsif ( $e->builder eq 'python_venv' ) {
                ok(
                    lives {
                        AI::SaveTheModels::Builder::PythonVenv::_validate_pkg_list( $e->torch_pkgs );
                        AI::SaveTheModels::Builder::PythonVenv::_validate_pkg_list( $e->extra_pkgs );
                    },
                    "profile '$pname' engine '" . $e->id . "' passes default PEP 508 validation"
                );
            }
        }
    }
};

subtest 'SEC-08: Streaming tar extraction rejects special entries and enforces file/byte quotas' => sub {
    my $tdir = $tmp->child('sec08-tar');
    $tdir->mkpath;

    # 1. Symlink entry rejected
    my $tar_sym = $tdir->child('sym.tar');
    {
        my $t = Archive::Tar->new;
        $t->add_data( 'evil_link', '', { type => SYMLINK, linkname => '/etc/passwd' } );
        $t->write("$tar_sym");
    }
    like(
        dies { AI::SaveTheModels::Builder::ReleaseBinary::_extract_tar_safely( "$tar_sym", "$tdir/out1" ) },
        qr/Refusing link or special device entry/i,
        'tar extractor rejects symlink entry'
    );

    # 2. FIFO special entry rejected
    my $tar_fifo = $tdir->child('fifo.tar');
    {
        my $t = Archive::Tar->new;
        $t->add_data( 'pipe_node', '', { type => FIFO } );
        $t->write("$tar_fifo");
    }
    like(
        dies { AI::SaveTheModels::Builder::ReleaseBinary::_extract_tar_safely( "$tar_fifo", "$tdir/out2" ) },
        qr/Refusing link or special device entry/i,
        'tar extractor rejects FIFO entry'
    );

    # 3. Entry size & file-count quotas enforced
    my $tar_big = $tdir->child('big.tar');
    {
        my $t = Archive::Tar->new;
        $t->add_data( 'f1.bin', 'A' x 200 );
        $t->add_data( 'f2.bin', 'B' x 200 );
        $t->write("$tar_big");
    }
    like(
        dies {
            AI::SaveTheModels::Builder::ReleaseBinary::_extract_tar_safely(
                "$tar_big", "$tdir/out3", max_files => 1
            );
        },
        qr/exceeds maximum entry count/i,
        'tar extractor enforces max_files quota'
    );
    like(
        dies {
            AI::SaveTheModels::Builder::ReleaseBinary::_extract_tar_safely(
                "$tar_big", "$tdir/out4", max_entry_bytes => 100
            );
        },
        qr/exceeds size limit/i,
        'tar extractor enforces max_entry_bytes quota'
    );
    like(
        dies {
            AI::SaveTheModels::Builder::ReleaseBinary::_extract_tar_safely(
                "$tar_big", "$tdir/out5", max_total_bytes => 300
            );
        },
        qr/exceeds total extracted size limit/i,
        'tar extractor enforces max_total_bytes quota'
    );
};

subtest 'SEC-18: Config::Loader blocks oversized YAML, duplicate keys, cyclic refs, and alias DAG bombs' => sub {
    # 1. Duplicate keys rejected
    like(
        dies { AI::SaveTheModels::Config::Loader->load_string("schema_version: 2\nschema_version: 2\n") },
        qr/Cannot parse YAML/i,
        'YAML::PP rejects duplicate keys'
    );

    # 2. Exponential shared-alias DAG bomb rejected rapidly without OOM
    my $bomb = "schema_version: 2\ndefaults:\n  a0: &a0 [x, x]\n";
    for my $i ( 1 .. 20 ) {
        my $prev = $i - 1;
        $bomb .= "  a$i: &a$i [*a$prev, *a$prev]\n";
    }
    $bomb .= "models: []\n";
    like(
        dies { AI::SaveTheModels::Config::Loader->load_string($bomb) },
        qr/maximum expanded node budget/i,
        'exponential YAML alias DAG bomb rejected cleanly'
    );

    # 3. Oversized YAML string rejected
    my $huge = "schema_version: 2\n# " . ( 'A' x ( 16 * 1024 * 1024 + 10 ) ) . "\n";
    like(
        dies { AI::SaveTheModels::Config::Loader->load_string($huge) },
        qr/exceeds maximum allowed size/i,
        'oversized YAML config rejected'
    );
};

done_testing;

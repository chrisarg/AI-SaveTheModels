use v5.36;
use Test2::V0;
use Archive::Tar;
use Digest::SHA qw(sha256_hex);
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels::Config::EngineSpec;
use AI::SaveTheModels::Config::ModelSpec;
use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::Engine::Registry;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Platform qw(is_win);

my $tmp      = tempdir();
my $base_dir = $tmp->child('install');
$base_dir->mkpath;

sub make_fake_exe ( $p ) {
    $p->parent->mkpath;
    $p->spew_raw("#!/bin/sh\nexit 0\n");
    chmod 0755, "$p" unless is_win();
    return "$p";
}

subtest 'Builder::Alien adapter resolves mock Alien::Base module' => sub {
    my $alien_bin = $tmp->child('mock_alien/bin');
    my $fake_bin  = make_fake_exe( $alien_bin->child('llama-server') );

    {
        no strict 'refs';
        $INC{'Alien/MockLlamaCpp.pm'} = __FILE__;
        *{'Alien::MockLlamaCpp::bin_dir'} = sub { return ("$alien_bin") };
        *{'Alien::MockLlamaCpp::exe'}     = sub { return 'llama-server' };
    }

    my $spec = AI::SaveTheModels::Config::EngineSpec->new(
        id           => 'llama.cpp',
        driver       => 'LlamaCpp',
        builder      => 'alien',
        alien_module => 'Alien::MockLlamaCpp',
    );

    my $reg = AI::SaveTheModels::Engine::Registry->new;
    my $res = $reg->install_engine( $spec, "$base_dir" );
    ok( $res->{ok}, 'Alien builder install succeeds for installed Alien module' );
    ok( $reg->is_engine_ready( $spec, "$base_dir" ), 'engine reported ready' );

    my $drv = $reg->get_engine('LlamaCpp');
    is( $drv->resolve_binary( $spec, "$base_dir", 'llama-server' ), $fake_bin, 'resolved llama-server from Alien::MockLlamaCpp' );

    my $missing_spec = AI::SaveTheModels::Config::EngineSpec->new(
        id           => 'missing-alien',
        driver       => 'Generic',
        builder      => 'alien',
        alien_module => 'Alien::DoesNotExistXYZ999',
    );
    like(
        dies { $reg->install_engine( $missing_spec, "$base_dir" ) },
        qr/cpanm Alien::DoesNotExistXYZ999/,
        'gives clear cpanm hint when Alien module is absent'
    );
};

subtest 'Builder::ReleaseBinary downloads, SHA256-verifies, extracts, and archives tarball' => sub {
    my $tar_file = $tmp->child('tool-v1.tar.gz');
    my $tar      = Archive::Tar->new;
    $tar->add_data( 'custom-cli', "#!/bin/sh\necho ok\n", { mode => 0755 } );
    $tar->write( "$tar_file", COMPRESS_GZIP );
    my $tar_bytes = $tar_file->slurp_raw;
    my $tar_sha   = sha256_hex($tar_bytes);

    my $mock_ua = bless {}, 'MockRelUA';
    {
        no strict 'refs';
        *{'MockRelUA::request'} = sub ( $self, $method, $url, $opts ) {
            my $resp = { success => 1, status => 200, headers => {}, content => '' };
            if ( my $cb = $opts->{data_callback} ) {
                $cb->( $tar_bytes, $resp );
            }
            else {
                $resp->{content} = $tar_bytes;
            }
            return $resp;
        };
    }

    my $http = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
    my $dl   = AI::SaveTheModels::Downloader::HTTPTiny->new( http => $http );
    my $reg  = AI::SaveTheModels::Engine::Registry->new( downloader => $dl );

    my $spec = AI::SaveTheModels::Config::EngineSpec->new(
        id              => 'custom-tool',
        driver          => 'Generic',
        builder         => 'release_binary',
        release_url     => 'https://github.com/example/tool/releases/download/v1/tool-v1.tar.gz',
        sha256          => $tar_sha,
        binary          => 'custom-cli',
        launch_template => [ '{binary}', '--model', '{model_path}', '--port', '{port}', '{flags}', '{extra_args}' ],
    );

    my $res = $reg->install_engine( $spec, "$base_dir" );
    ok( $res->{ok}, 'ReleaseBinary install succeeded' );
    ok( $base_dir->child('archives/engines_manifest.json')->is_file, 'archived release tarball and recorded manifest' );
    ok( $base_dir->child('custom-tool/bin/custom-cli')->is_file, 'extracted binary safely' );

    my $drv  = $reg->get_engine('Generic');
    my $ms   = AI::SaveTheModels::Config::ModelSpec->new( id => 'm', kind => 'generic', source => 'direct_url', flags => '--threads 4' );
    my $cmd  = $drv->build_launch_cmd( $spec, $ms, { default => '/models/m.bin' }, "$base_dir", port => 9001, extra_args => ['--verbose'] );
    is( $cmd->[1], '--model',       'Generic launch_template substituted --model' );
    is( $cmd->[2], '/models/m.bin', 'Generic substituted {model_path}' );
    is( $cmd->[4], '9001',          'Generic substituted {port}' );
    is( $cmd->[5], '--threads',     'Generic expanded {flags}' );
    is( $cmd->[7], '--verbose',     'Generic appended {extra_args}' );
};

subtest 'LlamaCpp, WhisperCpp, StableDiffusionCpp, Strata, and PythonVenv launch commands' => sub {
    my $reg = AI::SaveTheModels::Engine::Registry->new;

    # Seed fake compiled binaries
    my $llama_bin   = make_fake_exe( $base_dir->child('llama.cpp/build/bin/llama-server') );
    my $whisper_bin = make_fake_exe( $base_dir->child('whisper.cpp/build/bin/whisper-cli') );
    my $sd_bin      = make_fake_exe( $base_dir->child('stable-diffusion.cpp/build/bin/sd-cli') );
    my $strata_bin  = make_fake_exe( $base_dir->child('strata/build/bin/strata-server') );

    my $models_dir = $tmp->child('models/llm1');
    $models_dir->mkpath;
    my $q4 = $models_dir->child('model-Q4_K_M.gguf');
    my $q8 = $models_dir->child('model-Q8_0.gguf');
    $q4->spew_raw('q4');
    $q8->spew_raw('q8');

    # LlamaCpp with quant picker + loopback default + mmproj
    my $llama_spec = AI::SaveTheModels::Config::EngineSpec->new( id => 'llama.cpp', driver => 'LlamaCpp', builder => 'cmake' );
    my $llm_model  = AI::SaveTheModels::Config::ModelSpec->new( id => 'llm1', kind => 'hf_gguf', repo => 'org/m', flags => '-ngl 99 -ot ".ffn_.*_exps.=CPU"' );
    my $llama_cmd  = $reg->get_engine('LlamaCpp')->build_launch_cmd(
        $llama_spec,
        $llm_model,
        { dir => "$models_dir", default => "$q4", mmproj => '/tmp/mm.gguf' },
        "$base_dir",
        quant => 'Q8_0',
    );
    is( $llama_cmd->[0], $llama_bin, 'resolved llama-server binary' );
    is( $llama_cmd->[2], "$q8",      '--quant Q8_0 selected Q8_0 GGUF' );
    ok( ( grep { $_ eq '.ffn_.*_exps.=CPU' } @$llama_cmd ), 'preserved quoted MoE tensor override token' );
    ok( ( grep { $_ eq '127.0.0.1' } @$llama_cmd ), 'bound to 127.0.0.1 loopback by default' );
    ok( ( grep { $_ eq '/tmp/mm.gguf' } @$llama_cmd ), 'attached --mmproj' );

    # WhisperCpp
    my $wh_spec  = AI::SaveTheModels::Config::EngineSpec->new( id => 'whisper.cpp', driver => 'WhisperCpp', builder => 'cmake' );
    my $wh_model = AI::SaveTheModels::Config::ModelSpec->new( id => 'wh1', kind => 'whisper', source => 'whisper', model => 'large-v3-turbo' );
    my $wh_cmd   = $reg->get_engine('WhisperCpp')->build_launch_cmd(
        $wh_spec, $wh_model, { default => '/models/ggml-large-v3-turbo.bin' }, "$base_dir", extra_args => [ '-f', 'audio.wav' ]
    );
    is( $wh_cmd->[0], $whisper_bin, 'resolved whisper-cli' );
    is( $wh_cmd->[2], '/models/ggml-large-v3-turbo.bin', 'passed -m ggml path' );

    # StableDiffusionCpp (output flag heuristic when extra starts with --seed)
    my $sd_spec  = AI::SaveTheModels::Config::EngineSpec->new( id => 'stable-diffusion.cpp', driver => 'StableDiffusionCpp', builder => 'cmake' );
    my $sd_model = AI::SaveTheModels::Config::ModelSpec->new( id => 'flux1', kind => 'sd_flux', repo => 'org/flux', flags => '--steps 4' );
    my $sd_cmd   = $reg->get_engine('StableDiffusionCpp')->build_launch_cmd(
        $sd_spec,
        $sd_model,
        { dir => "$models_dir", default => "$q4", vae => '/v.safetensors', clip_l => '/c.safetensors', t5xxl => '/t.gguf' },
        "$base_dir",
        extra_args => [ 'desert dusk', '--seed', '42' ],
    );
    is( $sd_cmd->[0], $sd_bin, 'resolved sd-cli' );
    ok( ( grep { $_ eq 'flux1_out.png' } @$sd_cmd ), 'used default output PNG when next arg starts with -' );
    ok( ( grep { $_ eq '--seed' } @$sd_cmd ),        'forwarded trailing --seed flag' );

    # Strata
    my $st_spec  = AI::SaveTheModels::Config::EngineSpec->new( id => 'strata', driver => 'Strata', builder => 'cmake' );
    my $st_model = AI::SaveTheModels::Config::ModelSpec->new( id => 'qwen-strata', kind => 'hf_snapshot', repo => 'org/s', engine => 'strata' );
    my $st_cmd   = $reg->get_engine('Strata')->build_launch_cmd(
        $st_spec, $st_model, { default => '/models/qwen-strata' }, "$base_dir"
    );
    is( $st_cmd->[0], $strata_bin, 'resolved strata-server' );
    ok( ( grep { $_ eq '127.0.0.1' } @$st_cmd ), 'Strata defaults to loopback 127.0.0.1' );

    # PythonVenv info mode
    my $py_spec  = AI::SaveTheModels::Config::EngineSpec->new( id => 'python-default', driver => 'PythonVenv', builder => 'python_venv' );
    my $py_model = AI::SaveTheModels::Config::ModelSpec->new( id => 'biobert', kind => 'hf_snapshot', repo => 'org/bio' );
    my $py_info  = $reg->get_engine('PythonVenv')->build_launch_cmd(
        $py_spec, $py_model, { default => '/models/biobert' }, "$base_dir"
    );
    is( $py_info->{info},       1,                 'PythonVenv returns info hash when no script given' );
    is( $py_info->{model_path}, '/models/biobert', 'reports snapshot model path' );
};

done_testing;

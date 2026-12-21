use v5.36;
use Test2::V0;
use Crypt::PK::Ed25519;
use Digest::SHA qw(sha256_hex);
use JSON::MaybeXS qw(encode_json);
use MIME::Base64 qw(encode_base64);
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels::Catalog::Installed;
use AI::SaveTheModels::Config::EngineSpec;
use AI::SaveTheModels::Config::ModelSpec;
use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::Engine::LlamaCpp;
use AI::SaveTheModels::Engine::Strata;
use AI::SaveTheModels::Engine::WhisperCpp;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::Auditor;
use AI::SaveTheModels::Integrity::Manifest;
use AI::SaveTheModels::Platform qw(acquire_lock is_win release_lock);
use AI::SaveTheModels::Security qw(
  make_hf_curl_cfg
  parse_model_flags
  rel_to_local
  safe_filename
  sanitize_print
  validate_port
);
use AI::SaveTheModels::Source::DirectURL;
use AI::SaveTheModels::Source::HuggingFace;
use AI::SaveTheModels::Source::TheAIDB;
use AI::SaveTheModels::Transfer::Pool;
use AI::SaveTheModels::Transfer::Worker;
use AI::SaveTheModels::Types qw(FiniteNonNegNum PortNumber SafeFilename);
use AI::SaveTheModels::UI::Progress;

my $tmp = tempdir();

subtest 'SEC-09: Protocol-relative //host redirect auth stripping, max_response_bytes cap, and 599 diagnostics' => sub {
    is(
        AI::SaveTheModels::HTTP::_resolve_redirect( 'https://huggingface.co/a/b', '//cdn-lfs.hf.co/obj' ),
        'https://cdn-lfs.hf.co/obj',
        'resolves RFC 3986 protocol-relative //host to https://host'
    );
    is(
        AI::SaveTheModels::HTTP::_resolve_redirect( 'https://huggingface.co/a/b', '///malformed' ),
        undef,
        'rejects /// triple-slash redirect target'
    );

    my @seen_reqs;
    my $mock_ua = bless {}, 'MockSec09UA';
    {
        no strict 'refs';
        *{'MockSec09UA::request'} = sub ( $self, $method, $url, $opts ) {
            push @seen_reqs, { url => $url, headers => { %{ $opts->{headers} // {} } } };
            if ( $url =~ m{\Ahttps://huggingface\.co/} ) {
                return {
                    success => 0,
                    status  => 302,
                    reason  => 'Found',
                    headers => { location => '//cdn-lfs.example.com/weights.bin' },
                    content => '',
                };
            }
            if ( $url =~ /oversized/ ) {
                my $resp = { success => 1, status => 200, headers => {}, content => '' };
                if ( my $cb = $opts->{data_callback} ) {
                    eval { $cb->( 'X' x 500, $resp ) };
                    if ($@) {
                        return { success => 0, status => 599, reason => 'Internal Exception', headers => {}, content => "$@" };
                    }
                }
                else {
                    $resp->{content} = 'X' x 500;
                }
                return $resp;
            }
            if ( $url =~ /ssl-fail/ ) {
                return {
                    success => 0,
                    status  => 599,
                    reason  => 'Internal Exception',
                    headers => {},
                    content => "SSL connection failed: certificate verify failed\n",
                };
            }
            return { success => 1, status => 200, headers => {}, content => '{"ok":1}' };
        };
    }

    my $http = AI::SaveTheModels::HTTP->new(
        ua                 => $mock_ua,
        hf_token           => 'secret_canary_09',
        retries            => 3,
        backoff_base       => 0,
        max_response_bytes => 100,
    );

    # Protocol-relative redirect strips Authorization header
    my $data = $http->get_json('https://huggingface.co/org/repo/resolve/main/a.json');
    is( $data->{ok}, 1, 'followed protocol-relative redirect' );
    is( $seen_reqs[0]{headers}{Authorization}, 'Bearer secret_canary_09', 'sent HF_TOKEN to huggingface.co' );
    is( $seen_reqs[1]{url}, 'https://cdn-lfs.example.com/weights.bin', 'resolved //cdn-lfs.example.com cleanly' );
    ok( !exists $seen_reqs[1]{headers}{Authorization}, 'stripped HF_TOKEN across protocol-relative cross-origin redirect' );

    # Oversized buffered response aborts without retrying
    @seen_reqs = ();
    like(
        dies { $http->get_json('https://api.example.com/oversized') },
        qr/exceeded maximum allowed size/i,
        'max_response_bytes aborts oversized response and surfaces reason'
    );
    is( scalar(@seen_reqs), 1, 'deterministic 599 size-limit failure is not retried' );

    # 599 SSL diagnostic surfaced in get_json and HTTPTiny without retrying
    @seen_reqs = ();
    like(
        dies { $http->get_json('https://bad-tls.example.com/ssl-fail') },
        qr/HTTP 599.*certificate verify failed/i,
        'get_json surfaces 599 SSL diagnostic detail'
    );
    is( scalar(@seen_reqs), 1, 'deterministic 599 SSL failure is not retried' );

    my $dl    = AI::SaveTheModels::Downloader::HTTPTiny->new( http => $http );
    my $dlres = $dl->download_file( 'https://bad-tls.example.com/ssl-fail', $tmp->child('tls.part')->stringify );
    ok( !$dlres->{ok}, 'HTTPTiny reports failure on 599' );
    like( $dlres->{error}, qr/certificate verify failed/i, 'HTTPTiny surfaces 599 SSL diagnostic' );
};

subtest 'SEC-12: Manifest single-read verify, empty manifest fail, adjacent .sig warning, unlisted files & symlink key refusal' => sub {
    my $mdir = $tmp->child('sec12-models');
    $mdir->child('m1')->mkpath;
    my $w = $mdir->child('m1/weights.gguf');
    $w->spew_raw('hello-weights');

    my $auditor = AI::SaveTheModels::Integrity::Auditor->new;

    # 1. Empty manifest fails by default; passes with allow_empty => 1
    my $empty_mf = $tmp->child('sec12-empty.json');
    $empty_mf->spew_raw( encode_json( { manifest_version => 1, file_count => 0, files => [] } ) );
    my $rep_empty = $auditor->audit_offline( "$mdir", "$empty_mf" );
    ok( !$rep_empty->{ok}, 'empty manifest fails offline audit by default' );
    my $rep_allow = $auditor->audit_offline( "$mdir", "$empty_mf", allow_empty => 1 );
    ok( $rep_allow->{ok}, 'empty manifest passes when allow_empty => 1' );

    # 2. Signed manifest + adjacent .sig warning without public_key + unlisted file detection
    my $kp     = AI::SaveTheModels::Integrity::Manifest->generate_keypair;
    my $mf     = $mdir->child('manifest.json');
    my $priv_f = $tmp->child('sec12.key.pem');
    my $pub_f  = $tmp->child('sec12.pub.pem');
    $priv_f->spew_raw( $kp->{private_pem} );
    $pub_f->spew_raw( $kp->{public_pem} );

    AI::SaveTheModels::Integrity::Manifest->export_dir( "$mdir", "$mf", sign_key => "$priv_f" );
    ok( $mdir->child('manifest.json.sig')->is_file, 'created detached .sig' );

    # Without public_key -> warns about unverified .sig, still ignores manifest.json/.sig as unlisted
    my $rep_nosig = $auditor->audit_offline( "$mdir", "$mf" );
    ok( $rep_nosig->{ok}, 'unsigned audit passes files' );
    ok( ( grep { /--public-key was not supplied/ } @{ $rep_nosig->{warnings} } ), 'warns when adjacent .sig is unverified' );
    is( $rep_nosig->{unlisted}, [], 'manifest.json and manifest.json.sig are not reported as unlisted' );

    # Drop an unlisted extra file into models_dir
    my $extra = $mdir->child('m1/injected.py');
    $extra->spew_raw("print('injected')\n");
    my $rep_extra = $auditor->audit_offline( "$mdir", "$mf", public_key => "$pub_f" );
    ok( $rep_extra->{ok}, 'non-strict audit passes while reporting unlisted file' );
    is( $rep_extra->{unlisted}, ['m1/injected.py'], 'detected unlisted extra file in models_dir' );

    my $rep_strict = $auditor->audit_offline( "$mdir", "$mf", public_key => "$pub_f", strict => 1 );
    ok( !$rep_strict->{ok}, 'strict offline audit fails when unlisted file is present' );

    # 3. Symlinked public key file explicitly refused
    if ( !is_win() ) {
        my $sym_key = $tmp->child('sec12-sym.pub.pem');
        symlink( "$pub_f", "$sym_key" );
        like(
            dies { $auditor->audit_offline( "$mdir", "$mf", public_key => "$sym_key" ) },
            qr/Refusing symlink/i,
            'refuses symlinked Ed25519 public key file explicitly'
        );
    }
};

subtest 'SEC-13: parse_model_flags, server --host/--port flag block, and hardened exported run_model.pl' => sub {
    # Unbalanced quotes fail closed
    like(
        dies { parse_model_flags('-ngl 99 "unterminated') },
        qr/Unbalanced quotes/i,
        'parse_model_flags dies on unbalanced quotes instead of silently dropping flags'
    );

    # Bind flags forbidden for servers
    for my $bad ( '--host 0.0.0.0', '--host=0.0.0.0', '--port 9999', '--port=9999' ) {
        like(
            dies { parse_model_flags( $bad, forbid_bind_flags => 1 ) },
            qr/Refusing network bind flag/i,
            "parse_model_flags rejects '$bad' when forbid_bind_flags => 1"
        );
    }

    # Post-shellwords {host}/{port} substitution prevents quote injection
    my @toks = parse_model_flags(
        '--addr={host}:{port}',
        forbid_bind_flags => 1,
        vars              => { host => '127.0.0.1"injected', port => '8080' },
    );
    is( \@toks, ['--addr=127.0.0.1"injected:8080'], '{host}/{port} expanded post-shellwords as single token' );

    # Strata, LlamaCpp server, WhisperCpp server reject --host 0.0.0.0 in catalog flags
    my $base = $tmp->child('sec13-base');
    for my $p ( 'strata/build/bin/strata-server', 'llama.cpp/build/bin/llama-server', 'whisper.cpp/build/bin/whisper-server' ) {
        my $f = $base->child($p);
        $f->parent->mkpath;
        $f->spew_raw("#!/bin/sh\nexit 0\n");
        chmod oct('0755'), "$f" unless is_win();
    }

    my $st_spec  = AI::SaveTheModels::Config::EngineSpec->new( id => 'strata', driver => 'Strata', builder => 'cmake' );
    my $st_model = AI::SaveTheModels::Config::ModelSpec->new( id => 's1', kind => 'hf_snapshot', repo => 'org/s', flags => '--host 0.0.0.0' );
    like(
        dies { AI::SaveTheModels::Engine::Strata->new->build_launch_cmd( $st_spec, $st_model, { default => '/m' }, "$base" ) },
        qr/Refusing network bind flag/i,
        'Strata blocks --host 0.0.0.0 in catalog flags'
    );

    my $ll_spec  = AI::SaveTheModels::Config::EngineSpec->new( id => 'llama.cpp', driver => 'LlamaCpp', builder => 'cmake' );
    my $ll_model = AI::SaveTheModels::Config::ModelSpec->new( id => 'l1', kind => 'hf_gguf', repo => 'org/l', flags => '--host=0.0.0.0' );
    like(
        dies { AI::SaveTheModels::Engine::LlamaCpp->new->build_launch_cmd( $ll_spec, $ll_model, { default => '/m.gguf' }, "$base" ) },
        qr/Refusing network bind flag/i,
        'LlamaCpp server blocks --host=0.0.0.0 in catalog flags'
    );

    my $wh_spec  = AI::SaveTheModels::Config::EngineSpec->new( id => 'whisper.cpp', driver => 'WhisperCpp', builder => 'cmake' );
    my $wh_model = AI::SaveTheModels::Config::ModelSpec->new( id => 'w1', kind => 'whisper', source => 'whisper', model => 'tiny', flags => '--port 1234' );
    like(
        dies { AI::SaveTheModels::Engine::WhisperCpp->new->build_launch_cmd( $wh_spec, $wh_model, { default => '/m.bin' }, "$base", server => 1 ) },
        qr/Refusing network bind flag/i,
        'WhisperCpp server blocks --port in catalog flags'
    );

    # Hardened exported run_model.pl rejects PORT="8080\n", unbalanced quotes, and --host in llm flags
    my $cat = AI::SaveTheModels::Catalog::Installed->new(
        catalog_path => $base->child('.installed_catalog.json')->stringify,
    );
    my $launcher = $base->child('run_model.pl');
    $cat->export_standalone_launcher(
        "$launcher",
        llama_bin => "$^X",
        catalog   => {
            good_llm => { type => 'llm', dir => "$base", default => "$base/a.gguf", flags => '-ngl 99' },
            bad_bind => { type => 'llm', dir => "$base", default => "$base/a.gguf", flags => '--host 0.0.0.0' },
            bad_q    => { type => 'llm', dir => "$base", default => "$base/a.gguf", flags => '"unterminated' },
        },
    );

    my $run_launcher = sub ( $env_ref, @argv ) {
        local %ENV = ( %ENV, %$env_ref );
        my $out = '';
        open my $fh, '-|', $^X, "$launcher", @argv or die "pipe failed: $!";
        local $/;
        $out = <$fh>;
        close $fh;
        return ( $? >> 8, $out );
    };

    # Use IPC::Run3 to capture stderr cleanly without shell
    require IPC::Run3;
    my ( $out, $err );
    {
        local $ENV{PORT} = "8080\n";
        IPC::Run3::run3( [ $^X, "$launcher", 'good_llm' ], \undef, \$out, \$err );
        ok( $? != 0, 'exported run_model.pl rejects PORT with trailing newline' );
        like( $err, qr/Invalid PORT/i, 'diagnostic mentions Invalid PORT' );
    }
    {
        local $ENV{PORT} = '8080';
        IPC::Run3::run3( [ $^X, "$launcher", 'bad_bind' ], \undef, \$out, \$err );
        ok( $? != 0, 'exported run_model.pl rejects --host 0.0.0.0 in catalog flags' );
        like( $err, qr/Refusing network bind flag/i, 'diagnostic mentions bind flag refusal' );
    }
    {
        local $ENV{PORT} = '8080';
        IPC::Run3::run3( [ $^X, "$launcher", 'bad_q' ], \undef, \$out, \$err );
        ok( $? != 0, 'exported run_model.pl rejects unbalanced quotes in catalog flags' );
        like( $err, qr/Unbalanced quotes/i, 'diagnostic mentions unbalanced quotes' );
    }
};

subtest 'SEC-14: Case-folded and conflicting destination collisions rejected in Transfer::Pool and DirectURL' => sub {
    my $pool = AI::SaveTheModels::Transfer::Pool->new( models_dir => $tmp->child('sec14')->stringify );
    my $dest1 = $tmp->child('sec14/m/Model.gguf')->stringify;
    my $dest2 = $tmp->child('sec14/m/model.gguf')->stringify;

    # Case-folded collision
    like(
        dies {
            $pool->_normalize_queue(
                [
                    { model_id => 'm', url => 'https://example.com/Model.gguf', dest => $dest1 },
                    { model_id => 'm', url => 'https://example.com/model.gguf', dest => $dest2 },
                ]
            );
        },
        qr/collision/i,
        'Transfer::Pool rejects case-folded destination collision (Model.gguf vs model.gguf)'
    );

    # Same dest, differing URL
    like(
        dies {
            $pool->_normalize_queue(
                [
                    { model_id => 'm', url => 'https://example.com/a.gguf', dest => $dest1 },
                    { model_id => 'm', url => 'https://example.com/b.gguf', dest => $dest1 },
                ]
            );
        },
        qr/collision/i,
        'Transfer::Pool rejects conflicting duplicate destination with differing URL'
    );

    # Exact identical duplicate deduplicated idempotently
    my $q = $pool->_normalize_queue(
        [
            { model_id => 'm', url => 'https://example.com/a.gguf', dest => $dest1, sha256 => 'a' x 64 },
            { model_id => 'm', url => 'https://example.com/a.gguf', dest => $dest1, sha256 => 'a' x 64 },
        ]
    );
    is( scalar(@$q), 1, 'identical duplicate item deduplicated cleanly' );

    # DirectURL basename collision
    my $mock_ua = bless {}, 'MockSec14UA';
    {
        no strict 'refs';
        *{'MockSec14UA::request'} = sub { return { success => 1, status => 200, headers => {}, content => '' }; };
    }
    my $du = AI::SaveTheModels::Source::DirectURL->new(
        http => AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 ),
    );
    my $ms = AI::SaveTheModels::Config::ModelSpec->new(
        id     => 'dup-direct',
        kind   => 'direct_url',
        source => 'direct_url',
        files  => [
            { url => 'https://example.com/v1/weights.bin' },
            { url => 'https://example.com/v2/weights.bin' },
        ],
    );
    like(
        dies { $du->resolve_files( $ms, models_dir => "$tmp/sec14" ) },
        qr/collision/i,
        'Source::DirectURL rejects conflicting basename collision'
    );
};

subtest 'SEC-15: UTF-8-safe C0/C1/Bidi sanitization & rejection without corrupting valid UTF-8' => sub {
    # Decoded UTF-8 string with em-dash (U+2014), Greek, ANSI, C1 CSI, and RLO (U+202E)
    my $decoded_in = "hello \x{2014} \x{03a9} \x1b[31mred\x1b[0m \x{009b}32m \x{202e}fugg.py";
    my $decoded_out = sanitize_print($decoded_in);
    is( $decoded_out, "hello \x{2014} \x{03a9} [31mred[0m 32m fugg.py", 'decoded UTF-8 strips C0/C1/Bidi and preserves em-dash & Greek' );

    # Raw UTF-8 byte string: em-dash is \xE2\x80\x94 (contains 0x80 and 0x94 continuation bytes!)
    my $raw_emdash = "\xe2\x80\x94";
    my $raw_rlo    = "\xe2\x80\xae";
    my $raw_c1     = "\xc2\x9b";
    my $raw_in     = "hi $raw_emdash \x1b[31m$raw_c1$raw_rlo" . "ok";
    my $raw_out    = sanitize_print($raw_in);
    is( $raw_out, "hi $raw_emdash [31mok", 'raw UTF-8 byte string strips C0/C1/RLO without corrupting em-dash continuation bytes' );

    # Path validators reject Bidi RLO and C1 in both decoded and raw UTF-8
    my $base = $tmp->child('sec15');
    $base->mkpath;
    for my $bad ( "model_\x{202e}fugg.py", "model_${raw_rlo}fugg.py", "model_\x{009b}.gguf", "model_${raw_c1}.gguf" ) {
        ok( defined( dies { safe_filename($bad) } ), 'safe_filename rejects Bidi/C1' );
        ok( defined( dies { rel_to_local( "$base", $bad ) } ), 'rel_to_local rejects Bidi/C1' );
        ok( !SafeFilename->check($bad), 'Types::SafeFilename rejects Bidi/C1' );
    }

    # Auditor sanitizes ANSI in manifest model_id
    my $w = $base->child('m/a.bin');
    $w->parent->mkpath;
    $w->spew_raw('abc');
    my $mf = $base->child('m.json');
    $mf->spew_raw(
        encode_json(
            {
                manifest_version => 1,
                files            => [
                    { rel_path => 'm/a.bin', model_id => "evil\x1b[31m\nFAKE", size => 3, sha256 => sha256_hex('abc') },
                ],
            }
        )
    );
    my $rep = AI::SaveTheModels::Integrity::Auditor->new->audit_offline( "$base", "$mf" );
    unlike( $rep->{results}[0]{model_id}, qr/[\x00-\x1f\x7f]/, 'Auditor sanitizes control/ANSI bytes in model_id' );

    # HTTP::get_json sanitizes ANSI in JSON parse errors
    my $mock_ua = bless {}, 'MockSec15UA';
    {
        no strict 'refs';
        *{'MockSec15UA::request'} = sub {
            return { success => 1, status => 200, headers => {}, content => "\x1b[31mNOT_JSON" };
        };
    }
    my $http = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
    my $jerr = dies { $http->get_json('https://api.example.com/bad') };
    unlike( $jerr, qr/\x1b/, 'HTTP::get_json strips raw ESC from JSON parse errors' );

    # Poisoned lockfile PID read bounded & ASCII-digits-only
    my $lk_file = $base->child('.poison.lock');
    my $lk      = acquire_lock("$lk_file");
    # Overwrite lockfile content with ANSI garbage while holding lock
    {
        open my $wfh, '>:raw', "$lk_file" or die "open failed: $!";
        print {$wfh} "\x1b[31mEVIL_LOCK_PID\n" . ( 'A' x 200 );
        close $wfh;
    }
    my $lerr = dies { acquire_lock( "$lk_file", reentrant => 0 ) };
    like( $lerr, qr/PID unknown/, 'acquire_lock reports PID unknown on poisoned non-numeric lockfile' );
    unlike( $lerr, qr/\x1b/, 'acquire_lock error contains zero raw ANSI escape bytes' );
    release_lock($lk);
};

subtest 'SEC-16: ASCII-only port regexes, FiniteNonNegNum NaN/Inf rejection, and size normalization' => sub {
    # Unicode digits rejected by validate_port and PortNumber
    for my $bad_port ( "8080\x{0660}", "\x{0661}\x{0662}\x{0663}\x{0664}", "8080\n", 0, 70000 ) {
        ok( defined( dies { validate_port($bad_port) } ), 'validate_port rejects non-ASCII/out-of-range port' );
        ok( !PortNumber->check($bad_port), 'Types::PortNumber rejects non-ASCII/out-of-range port' );
    }

    # NaN / Inf / -Inf rejected by FiniteNonNegNum and attribute constructors
    for my $bad_num ( 'NaN', 'Inf', '-Inf' ) {
        ok( !FiniteNonNegNum->check($bad_num), "FiniteNonNegNum rejects '$bad_num'" );
        ok( defined( dies { AI::SaveTheModels::HTTP->new( backoff_base => $bad_num ) } ), "HTTP rejects backoff_base => '$bad_num'" );
        ok( defined( dies { AI::SaveTheModels::Transfer::Pool->new( models_dir => "$tmp", retry_wait => $bad_num ) } ), "Pool rejects retry_wait => '$bad_num'" );
        ok( defined( dies { AI::SaveTheModels::Transfer::Worker->new( backoff_base => $bad_num ) } ), "Worker rejects backoff_base => '$bad_num'" );
        ok( defined( dies { AI::SaveTheModels::UI::Progress->new( total_bytes => $bad_num ) } ), "Progress rejects total_bytes => '$bad_num'" );
    }
    ok( !FiniteNonNegNum->check(-1), 'FiniteNonNegNum rejects -1' );
    ok( defined( dies { AI::SaveTheModels::HTTP->new( backoff_base => -1 ) } ), 'HTTP rejects backoff_base => -1' );
    ok( defined( dies { AI::SaveTheModels::Transfer::Worker->new( backoff_base => -1 ) } ), 'Worker rejects backoff_base => -1' );
    ok( defined( dies { AI::SaveTheModels::UI::Progress->new( total_bytes => -1 ) } ), 'Progress rejects total_bytes => -1' );
    is( AI::SaveTheModels::Transfer::Pool->new( models_dir => "$tmp", retry_wait => -1 )->retry_wait, 0, 'Pool coerces negative retry_wait to 0 safely' );
    for my $bad_int ( 'NaN', 'Inf', '-Inf' ) {
        ok( defined( dies { AI::SaveTheModels::Transfer::Pool->new( models_dir => "$tmp", parallel => $bad_int ) } ), "Pool rejects parallel => '$bad_int'" );
        ok( defined( dies { AI::SaveTheModels::HTTP->new( timeout => $bad_int ) } ), "HTTP rejects timeout => '$bad_int'" );
    }

    # Malformed remote sizes normalized to undef; malformed manifest size rejected
    my $aidb = AI::SaveTheModels::Source::TheAIDB->new;
    my $norm = $aidb->_normalize_manifest_files(
        'org/repo',
        {
            files => [
                { path => 'a.gguf', size => {},          sha256 => '' },
                { path => 'b.gguf', size => '0 bytes',   sha256 => '' },
                { path => 'c.gguf', size => -10,         sha256 => '' },
                { path => 'd.gguf', size => 1234,        sha256 => '' },
            ],
        }
    );
    is( $norm->[0]{size}, undef, 'hashref size normalized to undef' );
    is( $norm->[1]{size}, undef, 'non-integer string size normalized to undef' );
    is( $norm->[2]{size}, undef, 'negative size normalized to undef' );
    is( $norm->[3]{size}, 1234,  'valid ASCII integer size preserved' );

    my $bad_mf = $tmp->child('sec16-bad-size.json');
    $bad_mf->spew_raw( encode_json( { manifest_version => 1, files => [ { rel_path => 'a.bin', size => '0 bytes', sha256 => '' } ] } ) );
    like(
        dies { AI::SaveTheModels::Integrity::Manifest->load_manifest("$bad_mf") },
        qr/Invalid file size/i,
        'Manifest->load_manifest rejects non-integer size'
    );
};

subtest 'SEC-17: HF_TOKEN control-byte refusal and Pool _cfg_dir cleanup & DESTROY error-global preservation' => sub {
    for my $bad_tok ( "abc\x07def", "abc\x1bdef", "abc\r\nX-Inject: 1", "abc\0def" ) {
        like(
            dies { make_hf_curl_cfg( 'https://huggingface.co/a/b', token => $bad_tok ) },
            qr/invalid control characters/i,
            'make_hf_curl_cfg rejects control bytes in HF_TOKEN'
        );
        my $h = AI::SaveTheModels::HTTP->new( hf_token => $bad_tok );
        like(
            dies { $h->_headers_for_url('https://huggingface.co/a/b') },
            qr/invalid control characters/i,
            'HTTP::_headers_for_url rejects control bytes in HF_TOKEN'
        );
    }

    # Pool cleans _cfg_dir in DESTROY without clobbering $!, $?, $@
    my $leaked_dir;
    {
        my $pool = AI::SaveTheModels::Transfer::Pool->new( models_dir => "$tmp" );
        my $d = $tmp->child('sec17-cfg-dir');
        $d->mkpath;
        $pool->_cfg_dir("$d");
        $leaked_dir = "$d";
        $@ = 'keep_eval_err';
        $! = 2;
        undef $pool;
        is( $@, 'keep_eval_err', 'Pool::DESTROY preserves $@' );
        is( int($!), 2, 'Pool::DESTROY preserves $!' );
    }
    ok( !-d $leaked_dir, 'Pool::DESTROY cleaned up _cfg_dir' );

    # Fallback to HTTPTiny does not create/leak _cfg_dir
    {
        no warnings 'redefine';
        local *AI::SaveTheModels::Downloader::Curl::check_available = sub { 0 };
        my $pool = AI::SaveTheModels::Transfer::Pool->new( models_dir => "$tmp" );
        my $dl   = $pool->downloader;
        is( $dl->name, 'http_tiny', 'fell back to HTTPTiny when curl unavailable' );
        is( $pool->_cfg_dir, undef, 'did not create _cfg_dir when falling back to HTTPTiny' );
    }
};

done_testing;

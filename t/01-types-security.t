use v5.36;
use Test2::V0;
use File::Spec;
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels::Types qw(
  SafeId SafeFilename HttpsUrl Sha256Hex RepoSlug LicenseToken PortNumber SafeHost
);
use AI::SaveTheModels::Security qw(
  sanitize_print compile_regex is_https_url is_hf_url safe_repo safe_name
  safe_filename assert_safe_arg rel_to_local atomic_write_raw make_hf_curl_cfg
  validate_host validate_port perl_sq yaml_escape uri_escape_path make_id
);
use AI::SaveTheModels::Platform qw(
  resolve_tool_with_source find_tool detect_jobs detect_os_info install_hints
  acquire_lock release_lock is_win
);
use AI::SaveTheModels::HTTP;

subtest 'Types constraints' => sub {
    ok( SafeId->check('qwen3-14b'),     'valid SafeId' );
    ok( !SafeId->check('-bad'),         'rejects leading dash SafeId' );
    ok( !SafeId->check('../escape'),    'rejects traversal SafeId' );
    ok( RepoSlug->check('org/model-1'), 'valid RepoSlug' );
    ok( !RepoSlug->check('../evil'),    'rejects dot-dot org in RepoSlug' );
    ok( !RepoSlug->check('org/..'),     'rejects dot-dot name in RepoSlug' );
    ok( HttpsUrl->check('https://huggingface.co/foo'), 'valid HttpsUrl' );
    ok( !HttpsUrl->check('http://huggingface.co/foo'), 'rejects http:// URL' );
    ok( Sha256Hex->check( 'a' x 64 ),   'valid Sha256Hex' );
    ok( !Sha256Hex->check('deadbeef'),  'rejects short Sha256Hex' );
    ok( LicenseToken->check('apache-2.0'), 'valid LicenseToken' );
    ok( !LicenseToken->check("mit\ninfra:"), 'rejects newline LicenseToken' );
    ok( PortNumber->check(8080),        'valid PortNumber' );
    ok( !PortNumber->check(70000),      'rejects out-of-range PortNumber' );
    ok( SafeHost->check('127.0.0.1'),   'valid SafeHost' );
    ok( !SafeHost->check('-evil'),      'rejects dash SafeHost' );
};

subtest 'Security primitives' => sub {
    is( sanitize_print("abc\x1b[31m\ndef\x7f"), 'abc[31mdef', 'strips C0/DEL control bytes' );
    ok( is_https_url('https://theaidb.org/api/v1/stats'), 'accepts HTTPS' );
    ok( !is_https_url('http://theaidb.org/api/v1/stats'), 'rejects HTTP' );
    ok( is_hf_url('https://huggingface.co/org/repo'),     'accepts exact huggingface.co' );
    ok( !is_hf_url('https://huggingface.co.evil.tld/x'),  'rejects lookalike domain' );
    ok( safe_repo('unsloth/Qwen3-14B-GGUF'),              'valid safe_repo' );
    ok( !safe_repo('unsloth/..'),                         'rejects .. in repo' );

    like( dies { compile_regex( 'test', 'a' x 600 ) }, qr/exceeds 512/, 'rejects >512 regex' );
    like( dies { compile_regex( 'test', '[unclosed' ) }, qr/Invalid test regex/, 'rejects bad regex' );
    like( dies { assert_safe_arg( '--evil', 'rev' ) }, qr/Unsafe rev/, 'rejects leading dash arg' );

    is( validate_host(undef), '127.0.0.1', 'default host is loopback' );
    is( validate_port(undef), 8080,        'default port is 8080' );
    like( dies { validate_host('-bad') }, qr/Invalid HOST/, 'rejects bad host' );
    like( dies { validate_port(0) },      qr/Invalid PORT/, 'rejects port 0' );

    is( perl_sq(q{a'b\c}), q{'a\'b\\\\c'}, 'perl_sq escapes quotes and backslashes' );
    is( yaml_escape("hi\n\"there\""), '"hi\\n\\"there\\""', 'yaml_escape escapes safely' );
    is( uri_escape_path('sub dir/file#1.gguf'), 'sub%20dir/file%231.gguf', 'uri_escape_path encodes segments' );
    is( make_id('Unsloth/Qwen3-14B-GGUF'), 'qwen3-14b-gguf', 'make_id normalizes slug' );
};

subtest 'Path containment, symlink refusal & atomic writes' => sub {
    my $tmp = tempdir();
    my $ok_path = rel_to_local( "$tmp", 'weights/model.gguf' );
    is( $ok_path, File::Spec->catfile( "$tmp", 'weights', 'model.gguf' ), 'valid relative path' );

    like( dies { rel_to_local( "$tmp", '../escape.gguf' ) }, qr/traversal/, 'blocks .. traversal' );
    like( dies { rel_to_local( "$tmp", '/etc/passwd' ) },    qr/Unsafe relative/, 'blocks rooted path' );
    like( dies { rel_to_local( "$tmp", 'C:evil.gguf' ) },    qr/Unsafe relative/, 'blocks drive prefix' );

    my $target = $tmp->child('data.txt');
    atomic_write_raw( "$target", "hello\n" );
    is( $target->slurp_raw, "hello\n", 'atomic_write_raw writes exact bytes' );

    if ( !is_win() ) {
        my $outside = tempdir();
        my $link = $tmp->child('sneaky');
        symlink( "$outside", "$link" ) or die "symlink: $!";
        like( dies { rel_to_local( "$tmp", 'sneaky/file.bin' ) }, qr/Refusing symlink/, 'refuses symlink dir hop' );

        my $file_link = $tmp->child('out_link.txt');
        symlink( "$target", "$file_link" ) or die "symlink: $!";
        like( dies { atomic_write_raw( "$file_link", "overwrite" ) }, qr/Refusing symlink/, 'atomic_write_raw refuses symlink' );
    }
};

subtest 'HF curl -K scoping and permissions' => sub {
    my $tmp = tempdir();
    local $ENV{HF_TOKEN} = 'hf_secret_123';

    my ( $p1, @a1 ) = make_hf_curl_cfg( 'https://example.com/file.bin', dir => "$tmp" );
    is( $p1, undef, 'no curl config created for non-HF URL' );
    is( \@a1, [], 'no auth args for non-HF URL' );

    my ( $p2, @a2 ) = make_hf_curl_cfg( 'https://huggingface.co/org/repo/resolve/main/a.gguf', dir => "$tmp" );
    ok( defined $p2 && -f $p2, 'created curl -K file for huggingface.co' );
    is( \@a2, [ '-K', $p2 ], 'returns -K flag pair' );
    if ( !is_win() ) {
        my $mode = ( stat($p2) )[2] & 0777;
        is( $mode, 0600, 'curl -K file has strict 0600 permissions' );
    }
    like( path($p2)->slurp_raw, qr/Authorization: Bearer hf_secret_123/, 'contains Bearer header' );
    unlink $p2;

    local $ENV{HF_TOKEN} = "bad\ntoken";
    like(
        dies { make_hf_curl_cfg( 'https://huggingface.co/x', dir => "$tmp" ) },
        qr/control characters/,
        'rejects newline in HF_TOKEN'
    );
};

subtest 'HTTP client HTTPS-only & redirect token isolation' => sub {
    my @recorded;
    my $mock_ua = bless {
        handler => sub ( $method, $url, $opts ) {
            push @recorded, { method => $method, url => $url, headers => $opts->{headers} };
            if ( $url eq 'https://huggingface.co/start' ) {
                return {
                    success => 0,
                    status  => 302,
                    headers => { location => 'https://cdn.example.net/payload.json' },
                };
            }
            if ( $url eq 'https://huggingface.co/downgrade' ) {
                return {
                    success => 0,
                    status  => 302,
                    headers => { location => 'http://insecure.example.net/x' },
                };
            }
            return {
                success => 1,
                status  => 200,
                content => '{"ok":true}',
                headers => {},
            };
        },
    }, 'MockUA';

    {
        no strict 'refs';
        *{'MockUA::request'} = sub ( $self, $m, $u, $o ) { return $self->{handler}->( $m, $u, $o ) };
    }

    my $http = AI::SaveTheModels::HTTP->new(
        ua           => $mock_ua,
        hf_token     => 'hf_tok_xyz',
        backoff_base => 0,
    );

    my $data = $http->get_json('https://huggingface.co/start');
    is( $data, { ok => T() }, 'followed HTTPS redirect and decoded JSON' );
    is( $recorded[0]{headers}{Authorization}, 'Bearer hf_tok_xyz', 'sent token to huggingface.co' );
    is( $recorded[1]{headers}{Authorization}, undef, 'stripped token on non-HF redirect hop' );

    like(
        dies { $http->get('http://huggingface.co/nope') },
        qr/Refusing non-HTTPS/,
        'rejects plain http:// request'
    );
    like(
        dies { $http->get('https://huggingface.co/downgrade') },
        qr/Refusing non-HTTPS redirect/,
        'rejects redirect downgrade to http://'
    );
};

subtest 'Platform tool resolution precedence (explicit -> PATH -> Alien::*) and locking' => sub {
    my $tmp      = tempdir();
    my $path_dir = $tmp->child('path_bin');
    my $alien_dir = $tmp->child('alien_bin');
    $path_dir->mkpath;
    $alien_dir->mkpath;

    my $alien_tool = $alien_dir->child('fakewidget');
    $alien_tool->spew_raw("#!/bin/sh\nexit 0\n");
    chmod 0755, "$alien_tool" unless is_win();

    # Define an in-memory mock Alien::FakeWidget class
    {
        no strict 'refs';
        $INC{'Alien/FakeWidget.pm'} = __FILE__;
        *{'Alien::FakeWidget::bin_dir'} = sub { return ("$alien_dir") };
    }

    my $r_alien = resolve_tool_with_source(
        'fakewidget',
        path_dirs     => ["$path_dir"],
        alien_modules => ['Alien::FakeWidget'],
    );
    is( $r_alien->{source},       'alien',             'falls back to installed Alien::* module' );
    is( $r_alien->{alien_module}, 'Alien::FakeWidget', 'records Alien provider name' );
    is( $r_alien->{path},         "$alien_tool",       'resolves binary inside Alien bin_dir' );

    # Now add a PATH binary and confirm PATH wins over Alien::*
    my $path_tool = $path_dir->child('fakewidget');
    $path_tool->spew_raw("#!/bin/sh\nexit 0\n");
    chmod 0755, "$path_tool" unless is_win();

    my $r_path = resolve_tool_with_source(
        'fakewidget',
        path_dirs     => ["$path_dir"],
        alien_modules => ['Alien::FakeWidget'],
    );
    is( $r_path->{source}, 'path',       'PATH takes precedence over Alien::*' );
    is( $r_path->{path},   "$path_tool", 'returns PATH executable' );

    # Explicit overrides PATH
    my $r_exp = resolve_tool_with_source(
        'fakewidget',
        explicit      => "$alien_tool",
        path_dirs     => ["$path_dir"],
        alien_modules => ['Alien::FakeWidget'],
    );
    is( $r_exp->{source}, 'explicit',    'explicit takes precedence over PATH' );
    is( $r_exp->{path},   "$alien_tool", 'returns explicit path' );

    # Jobs & OS info & install hints
    ok( detect_jobs() >= 1, 'detect_jobs returns >= 1' );
    my $os = detect_os_info();
    ok( length( $os->{family} ), 'detect_os_info returns family' );
    my $hints = install_hints( { distro => 'ubuntu', family => 'linux' } );
    like( $hints->{weights}, qr/apt-get/, 'ubuntu install hints include apt-get' );

    # Exclusive advisory lock
    my $lock_path = $tmp->child('.stm.lock');
    my $lock = acquire_lock("$lock_path");
    ok( -f "$lock_path", 'lockfile created' );
    like( dies { acquire_lock("$lock_path") }, qr/already writing/, 'second lock fails non-blockingly' );
    release_lock($lock);
    my $lock2 = acquire_lock("$lock_path");
    ok( $lock2, 're-acquires lock after release' );
    release_lock($lock2);
};

done_testing;

use v5.36;
use Test2::V0;
use Digest::SHA qw(sha256_hex);
use File::Spec;
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels;
use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::ReleaseBinary;
use AI::SaveTheModels::Config::EngineSpec;
use AI::SaveTheModels::Config::Loader;
use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Integrity::Manifest;
use AI::SaveTheModels::Platform qw(acquire_lock is_win release_lock);
use AI::SaveTheModels::Remover;
use AI::SaveTheModels::Security qw(
  atomic_write_raw
  is_unsafe_win_segment
  make_hf_curl_cfg
  rel_to_local
  safe_filename
  safe_name
  safe_repo
  sysopen_nosymlink_ro
  sysopen_nosymlink_wo
);
use AI::SaveTheModels::Types qw(RepoSlug SafeFilename SafeId);

my $tmp = tempdir();

# Synthetic victim file that must remain byte-for-byte untouched across all exploit tests
my $victim_dir  = $tmp->child('victim');
$victim_dir->mkpath;
my $victim_file = $victim_dir->child('important.txt');
my $victim_body = "IMMUTABLE_VICTIM_CONTENT_0123456789\n";
$victim_file->spew_raw($victim_body);

sub _can_symlink ($dir) {
    return 0 if is_win();
    my $probe = "$dir/.sym_probe";
    my $ok    = eval { symlink( "$victim_file", $probe ) };
    unlink $probe if $ok;
    return $ok ? 1 : 0;
}

my $CAN_SYMLINK = _can_symlink($tmp);

subtest 'SEC-01: ReleaseBinary sha256 requirement, binary traversal, fragment strip, symlink refusal & Alien containment' => sub {
    my $payload = "#!/bin/sh\necho payload\n";
    my $sha     = sha256_hex($payload);

    my $mock_ua = bless {}, 'MockSec01UA';
    {
        no strict 'refs';
        *{'MockSec01UA::request'} = sub ( $self, $method, $url, $opts ) {
            my $resp = { success => 1, status => 200, headers => {}, content => '' };
            if ( my $cb = $opts->{data_callback} ) {
                $cb->( $payload, $resp );
            }
            else {
                $resp->{content} = $payload;
            }
            return $resp;
        };
    }

    my $http    = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
    my $dl      = AI::SaveTheModels::Downloader::HTTPTiny->new( http => $http );
    my $builder = AI::SaveTheModels::Builder::ReleaseBinary->new( downloader => $dl );
    my $base    = $tmp->child('sec01-base');
    $base->mkpath;

    # 1. Missing sha256 rejected by default
    my $unverified_spec = AI::SaveTheModels::Config::EngineSpec->new(
        id          => 'unpinned-eng',
        driver      => 'Generic',
        builder     => 'release_binary',
        release_url => 'https://example.com/releases/tool-bin',
        binary      => 'tool-bin',
    );
    like(
        dies { $builder->install( $unverified_spec, "$base" ) },
        qr/requires a 64-hex 'sha256'.*--no-verify/i,
        'ReleaseBinary refuses unpinned release_url without sha256 by default'
    );

    # 2. Explicit allow_unverified => 1 succeeds
    my $ok_res = $builder->install( $unverified_spec, "$base", allow_unverified => 1 );
    ok( $ok_res->{ok}, 'ReleaseBinary succeeds when allow_unverified => 1 is explicitly passed' );
    ok( $base->child('unpinned-eng/bin/tool-bin')->is_file, 'binary installed safely in engine bin/' );

    # 3. Path traversal in EngineSpec.binary rejected; victim preserved
    my $trav_spec = AI::SaveTheModels::Config::EngineSpec->new(
        id          => 'trav-eng',
        driver      => 'Generic',
        builder     => 'release_binary',
        release_url => 'https://example.com/releases/tool.bin',
        sha256      => $sha,
        binary      => '../../../../victim/important.txt',
    );
    like(
        dies { $builder->install( $trav_spec, "$base" ) },
        qr/Unsafe release binary name/i,
        'ReleaseBinary rejects path traversal in binary field'
    );
    is( $victim_file->slurp_raw, $victim_body, 'victim file untouched after binary traversal attempt' );

    # 4. URL #fragment stripped before filename & tar detection
    my $frag_spec = AI::SaveTheModels::Config::EngineSpec->new(
        id          => 'frag-eng',
        driver      => 'Generic',
        builder     => 'release_binary',
        release_url => 'https://example.com/releases/mytool.bin#spoofed.tar.gz',
        sha256      => $sha,
        binary      => 'mytool',
    );
    my $frag_res = $builder->install( $frag_spec, "$base" );
    ok( $frag_res->{ok}, 'URL #fragment stripped so non-tar binary is not misparsed as tar.gz' );
    ok( $base->child('archives/frag-eng-mytool.bin')->is_file, 'staged archive name excludes #fragment' );

    # 5. Pre-created symlink at destination binary refused
    if ($CAN_SYMLINK) {
        my $sym_spec = AI::SaveTheModels::Config::EngineSpec->new(
            id          => 'sym-eng',
            driver      => 'Generic',
            builder     => 'release_binary',
            release_url => 'https://example.com/releases/symtool.bin',
            sha256      => $sha,
            binary      => 'symtool',
        );
        my $bin_dir = $base->child('sym-eng/bin');
        $bin_dir->mkpath;
        symlink( "$victim_file", $bin_dir->child('symtool') );
        like(
            dies { $builder->install( $sym_spec, "$base" ) },
            qr/Refusing symlink/i,
            'ReleaseBinary refuses pre-created symlink destination binary'
        );
        is( $victim_file->slurp_raw, $victim_body, 'victim file untouched after symlink binary trap' );
    }

    # 6. Builder::Alien refuses path traversal outside bin_dir
    my $alien_root = $tmp->child('sec01-alien');
    my $alien_bin  = $alien_root->child('bin');
    $alien_bin->mkpath;
    my $outside = $alien_root->child('escape-exe');
    $outside->spew_raw("#!/bin/sh\nexit 0\n");
    chmod oct('0755'), "$outside" unless is_win();

    {
        no strict 'refs';
        $INC{'Alien/MockSec01.pm'} = __FILE__;
        *{'Alien::MockSec01::bin_dir'} = sub { return ("$alien_bin") };
        *{'Alien::MockSec01::exe'}     = sub { return '../escape-exe' };
    }
    my $alien_spec = AI::SaveTheModels::Config::EngineSpec->new(
        id           => 'alien-trav',
        driver       => 'Generic',
        builder      => 'alien',
        alien_module => 'Alien::MockSec01',
        binary       => '../escape-exe',
    );
    my $alien_b = AI::SaveTheModels::Builder::Alien->new;
    is( $alien_b->resolve_alien_binary($alien_spec), undef, 'Alien builder refuses traversal outside bin_dir' );
};

subtest 'SEC-07: Windows ADS (:), reserved device names, trailing dot/space, and wildcards' => sub {
    my $base = $tmp->child('sec07-base');
    $base->mkpath;

    my @bad_filenames = (
        'weights.gguf:hidden',
        'C:relative.gguf',
        'CON',
        'con.gguf',
        'PRN.txt',
        'aux.json',
        'NUL',
        'nul.bin',
        'COM1',
        'com9.gguf',
        'LPT1.bin',
        "COM\x{00b9}.gguf",
        'CONIN$.txt',
        'CONOUT$',
        'model.gguf.',
        'model.gguf ',
        'bad<name>.gguf',
        'bad|name.gguf',
        'bad?name.gguf',
        'bad*name.gguf',
        'bad"name.gguf',
    );

    for my $bad (@bad_filenames) {
        ok( is_unsafe_win_segment($bad), "is_unsafe_win_segment rejects '$bad'" );
        ok( defined( dies { safe_filename($bad) } ), "safe_filename rejects '$bad'" );
        ok( defined( dies { rel_to_local( "$base", $bad ) } ), "rel_to_local rejects leaf '$bad'" );
        ok( defined( dies { rel_to_local( "$base", "sub/$bad" ) } ), "rel_to_local rejects nested 'sub/$bad'" );
        ok( !SafeFilename->check($bad), "Types::SafeFilename rejects '$bad'" );
    }

    for my $bad_id (qw(CON nul COM1 lpt2 aux prn model.)) {
        ok( defined( dies { safe_name($bad_id) } ), "safe_name rejects '$bad_id'" );
        ok( !SafeId->check($bad_id), "Types::SafeId rejects '$bad_id'" );
        ok( !safe_repo("org/$bad_id"), "safe_repo rejects 'org/$bad_id'" );
        ok( !safe_repo("$bad_id/repo"), "safe_repo rejects '$bad_id/repo'" );
        ok( !RepoSlug->check("org/$bad_id"), "Types::RepoSlug rejects 'org/$bad_id'" );
    }

    # Positive check: interior spaces remain allowed
    is( safe_filename('my model.gguf'), 'my model.gguf', 'safe_filename allows interior spaces' );
    ok( SafeFilename->check('my model.gguf'), 'Types::SafeFilename allows interior spaces' );
    my $spaced = rel_to_local( "$base", 'sub dir/my model.gguf' );
    like( $spaced, qr/my model\.gguf\z/, 'rel_to_local allows interior spaces' );
};

subtest 'SEC-10: Remover anchored single-pass deletion does not follow or chmod internal symlinks' => sub {
    skip_all 'symlinks unsupported on this OS' unless $CAN_SYMLINK;

    my $rm_root = $tmp->child('sec10-rm');
    my $models  = $rm_root->child('models');
    my $target  = $models->child('orphan-tree');
    $target->child('nested')->mkpath;
    my $ro_file = $target->child('nested/readonly.bin');
    $ro_file->spew_raw('readonly-data');
    chmod oct('0444'), "$ro_file";

    # Internal symlink to victim directory and victim file
    symlink( "$victim_dir",  $target->child('nested/link_to_victim_dir') );
    symlink( "$victim_file", $target->child('link_to_victim_file') );

    my $orig_mode = ( stat("$victim_file") )[2] & oct('07777');

    my ( $freed, $count, $errs ) = AI::SaveTheModels::Remover::_delete_tree_bottom_up("$target");
    is( $errs, [], 'single-pass deletion completes with zero errors' );
    ok( !$target->exists, 'target tree removed cleanly' );
    ok( $victim_file->is_file, 'victim file still exists' );
    is( $victim_file->slurp_raw, $victim_body, 'victim file content untouched' );
    is( ( stat("$victim_file") )[2] & oct('07777'), $orig_mode, 'victim file mode unchanged' );

    # Top-level symlink refused
    my $top_link = $models->child('top-symlink');
    symlink( "$victim_dir", "$top_link" );
    my ( undef, undef, $top_errs ) = AI::SaveTheModels::Remover::_delete_tree_bottom_up("$top_link");
    ok( @$top_errs > 0, 'top-level symlink target refused' );
    ok( $victim_file->is_file, 'victim untouched after top-level symlink refusal' );
    unlink "$top_link";
};

subtest 'SEC-11: Atomic O_NOFOLLOW sysopen helpers, HTTPTiny .part symlink trap, Ledger, Loader, and fchmod 0600' => sub {
    my $sdir = $tmp->child('sec11');
    $sdir->mkpath;

    # fchmod 0600 checks on POSIX
    my $secret_path = $sdir->child('secret.txt');
    atomic_write_raw( "$secret_path", "top-secret\n", mode => oct('0600') );
    if ( !is_win() ) {
        my $mode = ( stat("$secret_path") )[2] & oct('07777');
        is( $mode, oct('0600'), 'atomic_write_raw applies mode 0600 via fchmod' );
    }

    my ( $cfg_path, @curl_args ) = make_hf_curl_cfg(
        'https://huggingface.co/org/repo/resolve/main/file.bin',
        token => 'hf_test_token_value',
        dir   => "$sdir",
    );
    ok( defined $cfg_path && -f $cfg_path, 'make_hf_curl_cfg created temp auth config' );
    if ( !is_win() ) {
        my $mode = ( stat($cfg_path) )[2] & oct('07777');
        is( $mode, oct('0600'), 'make_hf_curl_cfg applies mode 0600 via fchmod before writing token' );
    }
    unlink $cfg_path;

    my $lock_file = $sdir->child('.test.lock');
    my $lk        = acquire_lock("$lock_file");
    if ( !is_win() ) {
        my $mode = ( stat("$lock_file") )[2] & oct('07777');
        is( $mode, oct('0600'), 'acquire_lock applies mode 0600 via fchmod' );
    }
    release_lock($lk);

    if ($CAN_SYMLINK) {
        my $sym_ro = $sdir->child('sym_ro.txt');
        symlink( "$victim_file", "$sym_ro" );
        like(
            dies { sysopen_nosymlink_ro("$sym_ro") },
            qr/Refusing symlink/i,
            'sysopen_nosymlink_ro refuses symlink'
        );
        like(
            dies { sysopen_nosymlink_wo("$sym_ro") },
            qr/Refusing symlink/i,
            'sysopen_nosymlink_wo refuses symlink'
        );
        like(
            dies { AI::SaveTheModels::Integrity::Ledger->sha256_file("$sym_ro") },
            qr/Refusing symlink/i,
            'Ledger->sha256_file refuses symlink'
        );
        like(
            dies { AI::SaveTheModels::Config::Loader->load_file("$sym_ro") },
            qr/Refusing symlink/i,
            'Config::Loader->load_file refuses symlink'
        );

        # HTTPTiny .part symlink trap
        my $mock_ua = bless {}, 'MockSec11UA';
        {
            no strict 'refs';
            *{'MockSec11UA::request'} = sub ( $self, $method, $url, $opts ) {
                my $resp = { success => 1, status => 200, headers => {}, content => '' };
                $opts->{data_callback}->( 'OVERWRITE_DATA', $resp ) if $opts->{data_callback};
                return $resp;
            };
        }
        my $http = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
        my $dl   = AI::SaveTheModels::Downloader::HTTPTiny->new( http => $http );
        my $part = $sdir->child('model.gguf.part');
        symlink( "$victim_file", "$part" );
        like(
            dies { $dl->download_file( 'https://example.com/model.gguf', "$part" ) },
            qr/Refusing symlink/i,
            'HTTPTiny refuses pre-created .part symlink'
        );
        is( $victim_file->slurp_raw, $victim_body, 'victim file untouched after .part symlink trap' );
    }
};

subtest 'Positive usability: Legitimately symlinked user-configured base_dir & models_dir roots work' => sub {
    skip_all 'symlinks unsupported on this OS' unless $CAN_SYMLINK;

    my $real_base   = $tmp->child('real-base');
    my $real_models = $tmp->child('real-models');
    $real_base->mkpath;
    $real_models->mkpath;

    my $link_base   = $tmp->child('link-base');
    my $link_models = $tmp->child('link-models');
    symlink( "$real_base",   "$link_base" );
    symlink( "$real_models", "$link_models" );

    my $mfile = $real_models->child('m1/weights.gguf');
    $mfile->parent->mkpath;
    $mfile->spew_raw('good-weights');

    my $resolved = rel_to_local( "$link_models", 'm1/weights.gguf' );
    ok( -f $resolved, 'rel_to_local succeeds through symlinked models_dir root' );

    my $manifest_out = $link_models->child('manifest.json');
    my $m = AI::SaveTheModels::Integrity::Manifest->export_dir( "$link_models", "$manifest_out" );
    is( $m->{file_count}, 1, 'Manifest::export_dir succeeds on symlinked models_dir root' );
};

done_testing;

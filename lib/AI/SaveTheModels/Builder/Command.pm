package AI::SaveTheModels::Builder::Command;
# ABSTRACT: Shell-free IPC::Run3 command runner, git sync, and source archiver

use v5.36;

# VERSION

use Exporter qw(import);
use Cwd qw(getcwd);
use File::Basename qw(dirname);
use File::Path qw(make_path);
use File::Spec;
use IPC::Run3 qw(run3);
use JSON::MaybeXS qw(decode_json encode_json);
use Path::Tiny qw(path);
use Time::HiRes qw(sleep);

use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Platform qw(find_tool is_exe is_win);
use AI::SaveTheModels::Security qw(
  assert_https_url
  assert_not_symlink
  assert_safe_arg
  assert_safe_cmd_args
  atomic_write_raw
  sanitize_print
);

our @EXPORT_OK = qw(
  run_cmd
  git_sync
  archive_git_source
  record_engine_archive
  resolve_build_binary
  validate_engine_env
);

# Security invariant (SEC-03): Block dynamic linker, interpreter, VCS/build wrapper,
# proxy, TLS trust-store, and shell environment overrides from untrusted configs
# unless --trust-config is explicitly enabled.
my $UNSAFE_ENV_KEY_RE =
  qr/\A(?:LD_|DYLD_|PATH\z|PERL|PYTHON|GIT_|RUSTC|CARGO_|CMAKE_|MAKE|SSL_|CURL_|HTTPS?_PROXY\z|ALL_PROXY\z|NO_PROXY\z|SHELL\z|BASH_ENV\z|ENV\z|IFS\z)/ia;

sub validate_engine_env ( $env_ref, %opts ) {
    return {} unless defined $env_ref;
    die "ERROR: Engine env must be a hashref.\n" unless ref($env_ref) eq 'HASH';
    for my $k ( sort keys %$env_ref ) {
        my $v = $env_ref->{$k};
        die "ERROR: Unsafe engine environment variable name '" . sanitize_print( $k // '' ) . "'\n"
          if !defined($k) || !length($k) || $k =~ /[\x00\r\n=]/;
        die "ERROR: Unsafe value for engine environment variable '" . sanitize_print($k) . "'\n"
          if !defined($v) || ref($v) || $v =~ /[\x00\r\n]/;
        if ( !$opts{trust_config} && $k =~ $UNSAFE_ENV_KEY_RE ) {
            die "ERROR: Refusing sensitive engine environment variable '"
              . sanitize_print($k)
              . "' from config (pass --trust-config to allow).\n";
        }
    }
    return $env_ref;
}

sub run_cmd ( $cmd_ref, %opts ) {
    die "ERROR: Command must be a non-empty arrayref.\n"
      unless ref($cmd_ref) eq 'ARRAY' && @$cmd_ref;

    validate_engine_env( $opts{env}, trust_config => $opts{trust_config} )
      if defined $opts{env};

    my $exe = find_tool( $cmd_ref->[0] )
      or die "ERROR: Required tool '" . sanitize_print( $cmd_ref->[0] ) . "' not found.\n";
    my @argv = ( $exe, @$cmd_ref[ 1 .. $#$cmd_ref ] );
    assert_safe_cmd_args(@argv);

    my $retries = int( $opts{retries} // 1 );
    $retries = 1 if $retries < 1;
    my $backoff = $opts{backoff_base} // 2;
    my $capture = $opts{capture} ? 1 : 0;
    my $cwd     = $opts{cwd};

    my ( $out, $err, $exit_code ) = ( '', '', 1 );

    for my $attempt ( 1 .. $retries ) {
        my $orig_cwd;
        if ( defined $cwd && length $cwd ) {
            $orig_cwd = getcwd();
            chdir($cwd) or die "ERROR: Cannot chdir to '$cwd': $!\n";
        }

        local %ENV = ( %ENV, %{ $opts{env} // {} } );

        ( $out, $err ) = ( '', '' );
        my $run_err;
        eval {
            if ($capture) {
                run3( \@argv, \undef, \$out, \$err );
            }
            else {
                run3( \@argv, \undef, undef, undef );
            }
            $exit_code = $? >> 8;
        };
        $run_err = $@;

        chdir($orig_cwd) if defined $orig_cwd;

        if ( !$run_err && $exit_code == 0 ) {
            return { ok => 1, exit_code => 0, stdout => $out, stderr => $err };
        }

        $err = "$run_err" if $run_err && !length($err);
        if ( $attempt < $retries && $backoff > 0 ) {
            my $delay = $backoff * ( 2**( $attempt - 1 ) );
            $delay = 60 if $delay > 60;
            sleep($delay);
        }
    }

    return {
        ok        => 0,
        exit_code => $exit_code || 1,
        stdout    => $out,
        stderr    => $err,
    };
}

sub git_sync ( $repo_url, $dest_dir, %opts ) {
    assert_https_url( $repo_url, 'git repository URL' );
    assert_not_symlink($dest_dir);

    my $rev       = $opts{rev} // '';
    my $recursive = $opts{recursive} ? 1 : 0;
    my $retries   = $opts{retries} // 3;
    my $capture   = $opts{capture} ? 1 : 0;

    assert_safe_arg( $rev, 'git rev' ) if length $rev;

    if ( -d File::Spec->catdir( $dest_dir, '.git' ) ) {
        # Security invariant (SEC-03): Verify existing checkout's origin remote matches
        # configured HTTPS repo URL before fetching to prevent stale-remote drift.
        my $origin_res = run_cmd(
            [ 'git', '-C', $dest_dir, 'remote', 'get-url', 'origin' ],
            capture => 1,
        );
        if ( $origin_res->{ok} ) {
            chomp( my $cur_origin = $origin_res->{stdout} // '' );
            if ( length($cur_origin) && $cur_origin ne $repo_url ) {
                die "ERROR: Existing git checkout '$dest_dir' has origin '"
                  . sanitize_print($cur_origin)
                  . "' which does not match configured repo '"
                  . sanitize_print($repo_url) . "'.\n";
            }
        }

        # Security invariant (SEC-03): Restrict all git network operations strictly to HTTPS.
        my $res = run_cmd(
            [ 'git', '-c', 'protocol.allow=https', '-C', $dest_dir, 'fetch', '--tags', '--prune', 'origin' ],
            retries => $retries,
            capture => $capture,
        );
        die "ERROR: git fetch failed for '$dest_dir': $res->{stderr}\n" unless $res->{ok};

        if ( length $rev ) {
            my $co = run_cmd(
                [ 'git', '-C', $dest_dir, 'checkout', '--force', $rev, '--' ],
                capture => $capture,
            );
            die "ERROR: git checkout '$rev' failed: $co->{stderr}\n" unless $co->{ok};
        }
        else {
            my $pull = run_cmd(
                [ 'git', '-c', 'protocol.allow=https', '-C', $dest_dir, 'pull', '--ff-only' ],
                retries => $retries,
                capture => $capture,
            );
            # Non-fatal if detached HEAD
            if ( !$pull->{ok} && $opts{strict_pull} ) {
                die "ERROR: git pull failed for '$dest_dir': $pull->{stderr}\n";
            }
        }
    }
    else {
        my $parent = dirname($dest_dir);
        make_path($parent) if length($parent) && $parent ne '.' && !-d $parent;
        # Security invariant (SEC-03): Restrict git clone (including --recursive submodules) to HTTPS.
        my @clone = ( 'git', '-c', 'protocol.allow=https', 'clone', '--depth', '1' );
        push @clone, '--recursive' if $recursive;
        push @clone, ( '--', $repo_url, $dest_dir );

        # If a specific commit SHA/tag rev is requested, do full clone so checkout works
        if ( length $rev ) {
            @clone = ( 'git', '-c', 'protocol.allow=https', 'clone' );
            push @clone, '--recursive' if $recursive;
            push @clone, ( '--', $repo_url, $dest_dir );
        }

        my $res = run_cmd( \@clone, retries => $retries, capture => $capture );
        die "ERROR: git clone failed for '$repo_url': $res->{stderr}\n" unless $res->{ok};

        if ( length $rev ) {
            my $co = run_cmd(
                [ 'git', '-C', $dest_dir, 'checkout', '--force', $rev, '--' ],
                capture => $capture,
            );
            die "ERROR: git checkout '$rev' failed: $co->{stderr}\n" unless $co->{ok};
        }
    }

    if ($recursive) {
        # Security invariant (SEC-03): Enforce HTTPS-only transport on .gitmodules submodules.
        my $sub = run_cmd(
            [ 'git', '-c', 'protocol.allow=https', '-C', $dest_dir, 'submodule', 'update', '--init', '--recursive' ],
            retries => $retries,
            capture => $capture,
        );
        die "ERROR: git submodule update failed: $sub->{stderr}\n" unless $sub->{ok};
    }

    return 1;
}

sub record_engine_archive ( $archive_dir, $engine_id, $archive_path, %meta ) {
    make_path($archive_dir) unless -d $archive_dir;
    my $manifest_file = File::Spec->catfile( $archive_dir, 'engines_manifest.json' );
    my $data          = {};
    if ( -f $manifest_file && !-l $manifest_file ) {
        my $decoded = eval { decode_json( path($manifest_file)->slurp_raw ) };
        $data = $decoded if !$@ && ref($decoded) eq 'HASH';
    }
    my $sha = AI::SaveTheModels::Integrity::Ledger->sha256_file($archive_path);
    my $sz  = -s $archive_path // 0;
    $data->{$engine_id} = {
        file   => path($archive_path)->basename,
        path   => $archive_path,
        size   => $sz + 0,
        sha256 => $sha,
        %meta,
    };
    atomic_write_raw( $manifest_file, encode_json($data) );
    return $data->{$engine_id};
}

sub archive_git_source ( $repo_dir, $archive_dir, $engine_id, %opts ) {
    die "ERROR: Git repository '$repo_dir' does not exist.\n"
      unless -d File::Spec->catdir( $repo_dir, '.git' );
    make_path($archive_dir) unless -d $archive_dir;
    my $out = File::Spec->catfile( $archive_dir, "$engine_id-source.tar.gz" );
    assert_not_symlink($out);

    my $head = run_cmd(
        [ 'git', '-C', $repo_dir, 'rev-parse', 'HEAD' ],
        capture => 1,
    );
    chomp( my $commit = $head->{ok} ? $head->{stdout} : 'unknown' );

    my $res = run_cmd(
        [ 'git', '-C', $repo_dir, 'archive', '--format=tar.gz', "--prefix=$engine_id/", '-o', $out, 'HEAD' ],
        capture => ( $opts{capture} // 1 ),
    );
    die "ERROR: git archive failed for '$engine_id': $res->{stderr}\n"
      unless $res->{ok};

    return record_engine_archive( $archive_dir, $engine_id, $out, commit => $commit, kind => 'git_source' );
}

sub resolve_build_binary ( $build_dir, $target_name ) {
    return unless defined $build_dir && -d $build_dir && defined $target_name && length $target_name;
    my @exts = is_win() ? ( '.exe', '' ) : ('');
    my @rel_dirs = (
        'bin',
        File::Spec->catdir( 'bin', 'Release' ),
        'Release',
        File::Spec->catdir( 'target', 'release' ),
        '',
    );

    for my $sub (@rel_dirs) {
        for my $ext (@exts) {
            my $cand = length($sub)
              ? File::Spec->catfile( $build_dir, $sub, "$target_name$ext" )
              : File::Spec->catfile( $build_dir, "$target_name$ext" );
            return $cand if is_exe($cand);
        }
    }
    return;
}

=head1 NAME

AI::SaveTheModels::Builder::Command - Shell-free IPC::Run3 build command and git archival helpers

=head1 DESCRIPTION

Executes external build commands strictly without C</bin/sh> or C<cmd.exe> via
L<IPC::Run3>, synchronizes Git repositories safely with pinned revision checks,
locates compiled binaries across single-config and multi-config build layouts,
and archives engine source tarballs with SHA256 manifests.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

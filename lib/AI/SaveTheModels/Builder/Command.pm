package AI::SaveTheModels::Builder::Command;
# ABSTRACT: Shell-free IPC::Run3 command runner, git sync, and source archiver

use v5.36;

# VERSION

use Exporter       qw(import);
use Cwd            qw(getcwd);
use File::Basename qw(dirname);
use File::Path     qw(make_path);
use File::Spec;
use IPC::Run3     qw(run3);
use JSON::MaybeXS qw(decode_json encode_json);
use Path::Tiny    qw(path);
use Time::HiRes   qw(sleep);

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

=for security
All external commands run strictly via `IPC::Run3::run3(\@argv, ...)` with a
resolved executable path, avoiding `/bin/sh` and `cmd.exe` completely. Config-
supplied environment maps pass through `validate_engine_env`, which blocks NUL/
CR/LF bytes unconditionally and rejects dynamic-linker, interpreter, VCS,
build-wrapper, proxy, TLS trust-store, and shell overrides unless
`trust_config` (`--trust-config`) is enabled (`SEC-03`). `git_sync` pins
network fetches, clones, pulls, and recursive submodule updates with
`-c protocol.allow=https`, verifies existing `origin` URLs match the
configured repository, and terminates revision checkouts with `--` (`SEC-03`).

=cut

=for portability
`resolve_build_binary` searches both single-config POSIX layouts (`bin`,
`target/release`, root) and multi-config CMake/MSVC layouts (`bin/Release`,
`Release`) while probing `.exe` before extensionless names on Windows.
`run_cmd` saves and restores `getcwd()` manually around `IPC::Run3::run3` so
`cwd` scoping behaves identically on POSIX and Windows without invoking a
shell `cd`.

=cut

# Security invariant (SEC-03): Block dynamic linker, interpreter, VCS/build wrapper,
# proxy, TLS trust-store, and shell environment overrides from untrusted configs
# unless --trust-config is explicitly enabled.
my $UNSAFE_ENV_KEY_RE
  = qr/\A(?:LD_|DYLD_|PATH\z|PERL|PYTHON|GIT_|RUSTC|CARGO_|CMAKE_|MAKE|SSL_|CURL_|HTTPS?_PROXY\z|ALL_PROXY\z|NO_PROXY\z|SHELL\z|BASH_ENV\z|ENV\z|IFS\z)/ia;

#-----------------------------------------------------------------------------
# Purpose : Validate a config-supplied environment hashref for safe keys/values
#           and enforce the sensitive-key blocklist unless `trust_config` is set.
# Args    : $env_ref - Optional HashRef mapping env var names to scalar values.
#           %opts    - Optional named arguments:
#                      trust_config => Bool (skip sensitive-key blocklist if true)
# Returns : Empty HashRef if `$env_ref` is undef; otherwise `$env_ref`.
# Throws  : Dies if `$env_ref` is not a HashRef, any key/value contains unsafe
#           bytes or refs, or a key matches `$UNSAFE_ENV_KEY_RE` while untrusted.
#-----------------------------------------------------------------------------
sub validate_engine_env ( $env_ref, %opts ) {
    return {}                                    unless defined $env_ref;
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

#-----------------------------------------------------------------------------
# Purpose : Execute an external command via shell-free `IPC::Run3::run3` with
#           optional cwd switching, validated env overrides, capture, and retries.
# Args    : $cmd_ref - Non-empty ArrayRef `[ $tool, @args ]`.
#           %opts    - Optional named arguments:
#                      cwd          => Directory to chdir into for the command
#                      env          => HashRef of validated environment overrides
#                      trust_config => Bool forwarded to `validate_engine_env`
#                      retries      => Int >= 1 (default 1)
#                      backoff_base => Seconds for exponential backoff (default 2, cap 60)
#                      capture      => Bool (capture stdout/stderr into result hash)
# Returns : HashRef `{ ok => Bool, exit_code => Int, stdout => Str, stderr => Str }`.
# Throws  : Dies if `$cmd_ref` is invalid, env validation fails, tool is missing,
#           arguments fail `assert_safe_cmd_args`, or `chdir` fails.
#-----------------------------------------------------------------------------
sub run_cmd ( $cmd_ref, %opts ) {
    # Phase 1: Validate command array, environment map, executable path, and args.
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

    # Phase 2: Execute with exponential backoff on non-zero exit or run3 exception.
    for my $attempt ( 1 .. $retries ) {
        my $orig_cwd;
        if ( defined $cwd && length $cwd ) {
            $orig_cwd = getcwd();
            chdir($cwd) or die "ERROR: Cannot chdir to '$cwd': $!\n";
        }

        local %ENV = ( %ENV, %{ $opts{env} // {} } );    # Scope env overrides to this attempt

        ( $out, $err ) = ( '', '' );
        my $run_err;
        eval {
            if ($capture) {
                run3( \@argv, \undef, \$out, \$err );
            }
            else {
                run3( \@argv, \undef, undef, undef );
            }
            $exit_code = $? >> 8;    # Extract child exit code from wait status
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

#-----------------------------------------------------------------------------
# Purpose : Clone or update a Git repository strictly over HTTPS, verifying
#           existing `origin`, checking out an optional pinned revision, and
#           updating recursive submodules.
# Args    : $repo_url - HTTPS repository URL (validated by `assert_https_url`).
#           $dest_dir - Target checkout directory (must not be a symlink).
#           %opts     - Optional named arguments:
#                       rev         => Tag/branch/SHA to force-checkout
#                       recursive   => Bool (clone/update submodules)
#                       retries     => Int (default 3)
#                       capture     => Bool (default 0)
#                       strict_pull => Bool (die if ff-only pull fails on detached HEAD)
# Returns : 1 on success.
# Throws  : Dies on non-HTTPS URL, symlink destination, mismatched origin remote,
#           unsafe rev token, or failed git fetch/clone/checkout/submodule call.
#-----------------------------------------------------------------------------
sub git_sync ( $repo_url, $dest_dir, %opts ) {
    # Phase 1: Validate HTTPS repository URL, destination path, and revision arg.
    assert_https_url( $repo_url, 'git repository URL' );
    assert_not_symlink($dest_dir);

    my $rev       = $opts{rev} // '';
    my $recursive = $opts{recursive} ? 1 : 0;
    my $retries   = $opts{retries} // 3;
    my $capture   = $opts{capture} ? 1 : 0;

    assert_safe_arg( $rev, 'git rev' ) if length $rev;

    # Phase 2: Update existing checkout or perform fresh clone over HTTPS only.
    if ( -d File::Spec->catdir( $dest_dir, '.git' ) ) {
        # Security invariant (SEC-03): Verify existing checkout's origin remote matches
        # configured HTTPS repo URL before fetching to prevent stale-remote drift.
        my $origin_res
          = run_cmd( [ 'git', '-C', $dest_dir, 'remote', 'get-url', 'origin' ], capture => 1, );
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
            [   'git', '-c', 'protocol.allow=https', '-C', $dest_dir, 'fetch', '--tags', '--prune',
                'origin'
            ],
            retries => $retries,
            capture => $capture,
        );
        die "ERROR: git fetch failed for '$dest_dir': $res->{stderr}\n" unless $res->{ok};

        if ( length $rev ) {
            my $co = run_cmd( [ 'git', '-C', $dest_dir, 'checkout', '--force', $rev, '--' ],
                capture => $capture, );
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
            my $co = run_cmd( [ 'git', '-C', $dest_dir, 'checkout', '--force', $rev, '--' ],
                capture => $capture, );
            die "ERROR: git checkout '$rev' failed: $co->{stderr}\n" unless $co->{ok};
        }
    }

    # Phase 3: Initialize/update nested submodules strictly over HTTPS when requested.
    if ($recursive) {
        # Security invariant (SEC-03): Enforce HTTPS-only transport on .gitmodules submodules.
        my $sub = run_cmd(
            [   'git',    '-c', 'protocol.allow=https', '-C', $dest_dir, 'submodule', 'update',
                '--init', '--recursive'
            ],
            retries => $retries,
            capture => $capture,
        );
        die "ERROR: git submodule update failed: $sub->{stderr}\n" unless $sub->{ok};
    }

    return 1;
}

#-----------------------------------------------------------------------------
# Purpose : Compute SHA256/size metadata for an engine archive and atomically
#           upsert it into `engines_manifest.json`.
# Args    : $archive_dir  - Directory holding archives and `engines_manifest.json`.
#           $engine_id    - Engine identifier key in the manifest JSON object.
#           $archive_path - Path to the archive file on disk.
#           %meta         - Additional metadata fields to merge into the entry.
# Returns : HashRef containing the persisted manifest entry for `$engine_id`.
# Throws  : Dies if directory creation, SHA256 hashing, or atomic write fails.
#-----------------------------------------------------------------------------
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
        size   => $sz + 0,                         # Force numeric JSON encoding
        sha256 => $sha,
        %meta,
    };
    atomic_write_raw( $manifest_file, encode_json($data) );
    return $data->{$engine_id};
}

#-----------------------------------------------------------------------------
# Purpose : Export a Git repository's `HEAD` commit as `<engine_id>-source.tar.gz`
#           and record its commit SHA and checksum in `engines_manifest.json`.
# Args    : $repo_dir    - Path to Git checkout directory (must contain `.git`).
#           $archive_dir - Output directory for the tarball and manifest JSON.
#           $engine_id   - Engine identifier used for filename and tar prefix.
#           %opts        - Optional `capture` boolean (default 1).
# Returns : Manifest entry HashRef returned by `record_engine_archive`.
# Throws  : Dies if `.git` is absent, output path is a symlink, or `git archive` fails.
#-----------------------------------------------------------------------------
sub archive_git_source ( $repo_dir, $archive_dir, $engine_id, %opts ) {
    die "ERROR: Git repository '$repo_dir' does not exist.\n"
      unless -d File::Spec->catdir( $repo_dir, '.git' );
    make_path($archive_dir) unless -d $archive_dir;
    my $out = File::Spec->catfile( $archive_dir, "$engine_id-source.tar.gz" );
    assert_not_symlink($out);

    my $head = run_cmd( [ 'git', '-C', $repo_dir, 'rev-parse', 'HEAD' ], capture => 1, );
    chomp( my $commit = $head->{ok} ? $head->{stdout} : 'unknown' );

    my $res = run_cmd(
        [   'git', '-C', $repo_dir, 'archive', '--format=tar.gz', "--prefix=$engine_id/", '-o',
            $out,  'HEAD'
        ],
        capture => ( $opts{capture} // 1 ),
    );
    die "ERROR: git archive failed for '$engine_id': $res->{stderr}\n"
      unless $res->{ok};

    return record_engine_archive(
        $archive_dir, $engine_id, $out,
        commit => $commit,
        kind   => 'git_source'
    );
}

#-----------------------------------------------------------------------------
# Purpose : Search standard single-config and multi-config build output
#           subdirectories for a compiled executable target.
# Args    : $build_dir   - Root build or engine directory.
#           $target_name - Executable basename without platform suffix.
# Returns : First matching executable path string, or undef if not found.
# Throws  : None.
#-----------------------------------------------------------------------------
sub resolve_build_binary ( $build_dir, $target_name ) {
    return
      unless defined $build_dir && -d $build_dir && defined $target_name && length $target_name;
    my @exts     = is_win() ? ( '.exe', '' ) : ('');
    my @rel_dirs = (
        'bin',     File::Spec->catdir( 'bin',    'Release' ),
        'Release', File::Spec->catdir( 'target', 'release' ),
        '',
    );

    for my $sub (@rel_dirs) {
        for my $ext (@exts) {
            my $cand
              = length($sub)
              ? File::Spec->catfile( $build_dir, $sub, "$target_name$ext" )
              : File::Spec->catfile( $build_dir, "$target_name$ext" );
            return $cand if is_exe($cand);
        }
    }
    return;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Builder::Command - Shell-free IPC::Run3 build command and git archival helpers

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Builder::Command>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Builder::Command qw(
        run_cmd
        git_sync
        archive_git_source
        record_engine_archive
        resolve_build_binary
        validate_engine_env
    );

    validate_engine_env( \%env, trust_config => 0 );
    git_sync( 'https://github.com/org/repo.git', $src_dir, rev => 'v1.0.0' );
    my $res = run_cmd( [ 'cmake', '--version' ], capture => 1 );
    my $exe = resolve_build_binary( "$src_dir/build", 'llama-server' );

=head1 DESCRIPTION

C<AI::SaveTheModels::Builder::Command> provides the shared execution, Git
synchronization, binary discovery, and archival primitives used by the engine
builders under C<AI::SaveTheModels::Builder::*>.

Every external command is executed strictly without C</bin/sh> or C<cmd.exe>
via L<IPC::Run3>. Under default untrusted-config hardening (C<SEC-03>):

=over 4

=item *

C<validate_engine_env> blocks NUL/CR/LF bytes unconditionally and refuses
sensitive overrides (C<LD_*>, C<DYLD_*>, C<PATH>, C<PERL*>, C<PYTHON*>,
C<GIT_*>, C<RUSTC*>, C<CARGO_*>, C<CMAKE_*>, C<MAKE*>, C<SSL_*>, C<CURL_*>,
C<HTTP_PROXY>/C<HTTPS_PROXY>/C<ALL_PROXY>/C<NO_PROXY>, C<SHELL>, C<BASH_ENV>,
C<ENV>, and C<IFS>) unless C<< trust_config => 1 >> is supplied.

=item *

C<git_sync> passes C<-c protocol.allow=https> on all network-facing Git
invocations (fetch, pull, clone, and recursive submodule updates), verifies
that any existing checkout's C<origin> remote matches the configured HTTPS
URL, and terminates checkouts with C<git checkout --force E<lt>revE<gt> -->.

=back

=head1 SUBROUTINES/METHODS

None exported by default; all six functions are in C<@EXPORT_OK>:

=over 4

=item C<validate_engine_env( $env_ref, %opts )>

Validates a hashref of environment variable overrides. Dies on malformed
names/values or sensitive keys unless C<< trust_config => 1 >>. Returns
C<{}> if C<$env_ref> is undefined, or C<$env_ref> otherwise.

=item C<run_cmd( $cmd_ref, %opts )>

Executes C<$cmd_ref> (arrayref) via C<IPC::Run3::run3> using the executable
resolved by L<AI::SaveTheModels::Platform/find_tool>. Supports C<cwd>, C<env>,
C<trust_config>, C<retries> (default C<1>), C<backoff_base> (default C<2>,
capped at 60 s), and C<capture> (default C<0>). Returns a hashref with C<ok>,
C<exit_code>, C<stdout>, and C<stderr>.

=item C<git_sync( $repo_url, $dest_dir, %opts )>

Clones or updates C<$repo_url> into C<$dest_dir> strictly over HTTPS. Uses
shallow C<--depth 1> clones when no C<rev> is specified and full clones when a
pinned C<rev> is requested. Supports C<rev>, C<recursive>, C<retries>
(default C<3>), C<capture> (default C<0>), and C<strict_pull>. Returns C<1>.

=item C<record_engine_archive( $archive_dir, $engine_id, $archive_path, %meta )>

Computes the SHA256 digest and byte size of C<$archive_path> and atomically
updates C<E<lt>archive_dirE<gt>/engines_manifest.json>. Returns the stored
entry hashref.

=item C<archive_git_source( $repo_dir, $archive_dir, $engine_id, %opts )>

Exports C<HEAD> to C<E<lt>archive_dirE<gt>/E<lt>engine_idE<gt>-source.tar.gz>
via C<git archive> and records it with C<record_engine_archive>.

=item C<resolve_build_binary( $build_dir, $target_name )>

Searches C<bin>, C<bin/Release>, C<Release>, C<target/release>, and
C<$build_dir> directly (trying C<.exe> first on Windows) and returns the first
executable path found, or C<undef>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing sensitive engine environment variable 'E<lt>keyE<gt>' from config (pass --trust-config to allow).>

Thrown when C<env> attempts to set a restricted environment key while
C<trust_config> is false (C<SEC-03>).

=item C<ERROR: Existing git checkout 'E<lt>dirE<gt>' has origin 'E<lt>curE<gt>' which does not match configured repo 'E<lt>repoE<gt>'.>

Thrown by C<git_sync> when an existing directory's C<origin> remote differs
from the configured HTTPS repository URL (C<SEC-03>).

=item C<ERROR: Unsafe engine environment variable name ...> / C<ERROR: Unsafe value for engine environment variable ...>

Thrown when C<env> contains empty keys, C<=>, NUL, CR, LF, undefined values,
or references.

=item C<ERROR: Required tool 'E<lt>toolE<gt>' not found.>

Thrown by C<run_cmd> when C<find_tool> cannot locate C<< $cmd_ref->[0] >>.

=item C<ERROR: git fetch/clone/checkout/submodule update failed ...>

Thrown by C<git_sync> when the corresponding Git subprocess exits non-zero.

=back

=head1 CONFIGURATION AND ENVIRONMENT

C<run_cmd> merges validated overrides from C<< $opts{env} >> into a localized
copy of C<%ENV> for the duration of each subprocess invocation.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Cwd>, L<Exporter>, L<File::Basename>, L<File::Path>,
L<File::Spec>, L<Time::HiRes>.

=item *

CPAN modules: L<IPC::Run3>, L<JSON::MaybeXS>, L<Path::Tiny>.

=item *

Distribution modules: L<AI::SaveTheModels::Integrity::Ledger>,
L<AI::SaveTheModels::Platform>, L<AI::SaveTheModels::Security>.

=item *

External tools: C<git> (for C<git_sync> and C<archive_git_source>).

=back

=head1 INCOMPATIBILITIES

None reported. On Windows, C<resolve_build_binary> probes C<.exe> before
extensionless names and C<run_cmd> manages C<cwd> via C<getcwd()>/C<chdir()>.

=head1 BUGS AND LIMITATIONS

If C<git remote get-url origin> fails on an existing C<.git> directory (for
example, a checkout with no C<origin> remote yet), the origin-mismatch check
is skipped and the subsequent C<git fetch> reports the error.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENCE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos.

Licensed under the Apache License, Version 2.0 (the "License"); you may not
use this file except in compliance with the License. You may obtain a copy of
the License at L<http://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations under
the License.

=cut

package AI::SaveTheModels::Builder::CMake;
# ABSTRACT: Git + CMake configure/build engine builder with optional source archival

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Command qw(
  archive_git_source
  git_sync
  resolve_build_binary
  run_cmd
  validate_engine_env
);
use AI::SaveTheModels::Platform qw(detect_jobs find_tool is_bsd);
use AI::SaveTheModels::Security qw(
  assert_safe_arg
  assert_safe_cmd_args
  atomic_write_raw
  sanitize_print
);

with 'AI::SaveTheModels::Role::Builder';

=for portability
On BSD systems (where default `make` is BSD make rather than GNU make), CMake
configure automatically injects `-DCMAKE_MAKE_PROGRAM=<gmake>` if `gmake` is
available and the caller did not specify `CMAKE_MAKE_PROGRAM` explicitly. The
build step always passes `--config Release` so both single-config (Ninja /
Makefiles) and multi-config (Visual Studio / Xcode) generators emit optimized
release binaries consistently.

=cut

=for security
`_validate_cmake_flags` enforces a default-deny policy on `cmake` flags from
untrusted configs (`SEC-03`): only `-DVAR[:TYPE]=VAL`, `-D VAR[:TYPE]=VAL`,
`-G`, `-A`, `-T`, `-Wno-dev`, and `-Wdev` are permitted, and variables that can
invoke arbitrary programs (`CMAKE_MAKE_PROGRAM`, `CMAKE_PROJECT_*INCLUDE*`,
`CMAKE_*_COMPILER*`, `CMAKE_*_LAUNCHER*`, `CMAKE_TOOLCHAIN_FILE`,
`CMAKE_COMMAND`) are rejected unless `trust_config` (`--trust-config`) is set.

=cut

# Security invariant (SEC-03): Block CMake script/toolchain/compiler/launcher variables
# that enable arbitrary command execution from untrusted configs unless --trust-config is set.
my $UNSAFE_CMAKE_VAR_RE
  = qr/\A(?:CMAKE_MAKE_PROGRAM|CMAKE_PROJECT_.*INCLUDE.*|CMAKE_.*_COMPILER.*|CMAKE_.*_LAUNCHER.*|CMAKE_TOOLCHAIN_FILE|CMAKE_COMMAND)\z/ia;

#-----------------------------------------------------------------------------
# Purpose : Validate CMake configure flags from engine configuration against
#           the default-deny variable and flag policy unless `trust_config`
#           is enabled.
# Args    : $flags_ref - Optional ArrayRef of CMake CLI flags.
#           %opts      - Optional named arguments:
#                        trust_config => Bool (skip allowlist when true)
# Returns : List of validated CMake flag strings.
# Throws  : Dies on unsafe argument bytes, missing option value, unsafe CMake
#           variable, or disallowed flag when `trust_config` is false.
#-----------------------------------------------------------------------------
sub _validate_cmake_flags ( $flags_ref, %opts ) {
    my @flags = @{ $flags_ref // [] };
    assert_safe_cmd_args(@flags);
    return @flags if $opts{trust_config};

    my $i = 0;
    while ( $i < @flags ) {
        my $f = $flags[$i];
        if ( $f =~ /\A-D([A-Za-z_][A-Za-z0-9_]*)(?::[A-Za-z]+)?=(.*)\z/sa )
        {    # /sa: single-line dot, ASCII var
            my $var = $1;
            if ( $var =~ $UNSAFE_CMAKE_VAR_RE ) {
                die "ERROR: Refusing unsafe CMake variable '"
                  . sanitize_print($var)
                  . "' from config (pass --trust-config to allow).\n";
            }
            $i++;
            next;
        }
        if ( $f eq '-D' && $i + 1 < @flags ) {
            my $next = $flags[ $i + 1 ];
            if ( $next =~ /\A([A-Za-z_][A-Za-z0-9_]*)(?::[A-Za-z]+)?=(.*)\z/sa ) {
                my $var = $1;
                if ( $var =~ $UNSAFE_CMAKE_VAR_RE ) {
                    die "ERROR: Refusing unsafe CMake variable '"
                      . sanitize_print($var)
                      . "' from config (pass --trust-config to allow).\n";
                }
                $i += 2;
                next;
            }
        }
        if ( $f eq '-G' || $f eq '-A' || $f eq '-T' ) {
            die "ERROR: CMake option '$f' requires a value.\n" if $i + 1 >= @flags;
            assert_safe_arg( $flags[ $i + 1 ], "cmake $f value" );
            $i += 2;
            next;
        }
        if ( $f =~ /\A-[GAT].+/ || $f eq '-Wno-dev' || $f eq '-Wdev' ) {
            $i++;
            next;
        }
        die "ERROR: Refusing unsafe CMake flag '"
          . sanitize_print($f)
          . "' from config (pass --trust-config to allow).\n";
    }
    return @flags;
}

# Role::Builder canonical identifier accessor.
sub builder_name ($self) { return 'cmake'; }

#-----------------------------------------------------------------------------
# Purpose : Check whether the engine build is ready via `.build_ok` stamp or
#           presence of any compiled target executable.
# Args    : $self     - AI::SaveTheModels::Builder::CMake instance.
#           $spec     - Engine specification object providing `id` and `targets`.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if built, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_built ( $self, $spec, $base_dir ) {
    my $build_dir = File::Spec->catdir( $base_dir, $spec->id, 'build' );
    return 1 if -f File::Spec->catfile( $build_dir, '.build_ok' );
    for my $t ( @{ $spec->targets } ) {
        return 1 if defined resolve_build_binary( $build_dir, $t );
    }
    return 0;
}

#-----------------------------------------------------------------------------
# Purpose : Sync the Git source tree, configure and build CMake targets in
#           Release mode, write `.build_ok`, and optionally archive sources.
# Args    : $self     - AI::SaveTheModels::Builder::CMake instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
#           %opts     - Optional named arguments (`resume`, `jobs`, `retries`,
#                       `capture`, `trust_config`, `archive_engines`,
#                       `archive_dir`).
# Returns : HashRef with keys `ok`, `skipped`, `id`, `build_dir`, and optional
#           `archived`.
# Throws  : Dies if `git`/`cmake` is missing, `repo` is unset, flags/env/targets
#           fail validation, `git_sync` fails, or configure/build fails.
#-----------------------------------------------------------------------------
sub install ( $self, $spec, $base_dir, %opts ) {
    my $id        = $spec->id;
    my $src_dir   = File::Spec->catdir( $base_dir, $id );
    my $build_dir = File::Spec->catdir( $src_dir,  'build' );

    # Phase 1: Honor --resume stamp and check tool prerequisites.
    return { ok => 1, skipped => 1, id => $id, build_dir => $build_dir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    find_tool('git')   or die "ERROR: 'git' not found for building '$id'.\n";
    find_tool('cmake') or die "ERROR: 'cmake' not found for building '$id'.\n";

    my $repo = $spec->repo
      or die "ERROR: Engine '$id' (cmake) requires 'repo'.\n";

    # Phase 2: Validate config-supplied CMake flags and environment overrides.
    my @cmake_flags = _validate_cmake_flags( $spec->cmake, trust_config => $opts{trust_config} );
    validate_engine_env( $spec->env, trust_config => $opts{trust_config} );

    # Phase 3: Sync HTTPS Git source tree and configure CMake project.
    git_sync(
        $repo, $src_dir,
        rev       => $spec->rev,
        recursive => $spec->recursive,
        retries   => $opts{retries} // 3,
        capture   => $opts{capture} // 0,
    );

    my @cfg_cmd = ( 'cmake', '-S', $src_dir, '-B', $build_dir, @cmake_flags );
    if ( is_bsd() && !grep {/-DCMAKE_MAKE_PROGRAM=/} @cmake_flags ) {
        if ( my $gmake = find_tool('gmake') ) {
            push @cfg_cmd, "-DCMAKE_MAKE_PROGRAM=$gmake";
        }
    }

    my $cfg = run_cmd(
        \@cfg_cmd,
        env          => $spec->env,
        trust_config => $opts{trust_config},
        capture      => $opts{capture} // 0,
    );
    die "ERROR: CMake configure failed for '$id': $cfg->{stderr}\n" unless $cfg->{ok};

    # Phase 4: Build requested targets in Release mode with bounded parallelism.
    my $jobs = int( $opts{jobs} // detect_jobs() );
    $jobs = 1 if $jobs < 1;

    my @build_cmd = ( 'cmake', '--build', $build_dir, '--config', 'Release', '-j', "$jobs" );
    if ( @{ $spec->targets } ) {
        for my $t ( @{ $spec->targets } ) {
            assert_safe_arg( $t, 'cmake target' );
        }
        push @build_cmd, ( '--target', @{ $spec->targets } );
    }

    my $bld = run_cmd(
        \@build_cmd,
        env          => $spec->env,
        trust_config => $opts{trust_config},
        capture      => $opts{capture} // 0,
    );
    die "ERROR: CMake build failed for '$id': $bld->{stderr}\n" unless $bld->{ok};

    # Phase 5: Write completion marker and optional source archive.
    atomic_write_raw( File::Spec->catfile( $build_dir, '.build_ok' ), "ok\n" );

    my $archived;
    if ( $spec->archive_source || $opts{archive_engines} ) {
        $archived = $self->archive( $spec, $base_dir, %opts );
    }

    return {
        ok        => 1,
        skipped   => 0,
        id        => $id,
        build_dir => $build_dir,
        archived  => $archived,
    };
}

#-----------------------------------------------------------------------------
# Purpose : Archive the engine's Git HEAD into a `.tar.gz` bundle with SHA256
#           manifest metadata.
# Args    : $self     - AI::SaveTheModels::Builder::CMake instance.
#           $spec     - Engine specification object providing `id`.
#           $base_dir - Managed engine base directory.
#           %opts     - Optional `archive_dir` and `capture` overrides.
# Returns : Archive manifest entry HashRef from `archive_git_source`.
# Throws  : Dies if repository or `git archive` fails.
#-----------------------------------------------------------------------------
sub archive ( $self, $spec, $base_dir, %opts ) {
    my $src_dir     = File::Spec->catdir( $base_dir, $spec->id );
    my $archive_dir = $opts{archive_dir} // File::Spec->catdir( $base_dir, 'archives' );
    return archive_git_source( $src_dir, $archive_dir, $spec->id, capture => $opts{capture} // 1 );
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Builder::CMake - Git and CMake inference engine builder

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Builder::CMake> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Builder::CMake;

    my $builder = AI::SaveTheModels::Builder::CMake->new;
    my $res     = $builder->install(
        $engine_spec,
        $engines_dir,
        resume       => 1,
        trust_config => 0,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Builder::CMake> implements
L<AI::SaveTheModels::Role::Builder> for C/C++ inference engines built with
CMake. It clones or updates a Git repository strictly over HTTPS via
L<AI::SaveTheModels::Builder::Command/git_sync>, configures and compiles CMake
targets using shell-free L<IPC::Run3>, supports BSD C<gmake> auto-detection
and multi-config Release generators, writes a C<build/.build_ok> stamp for
C<--resume>, and optionally archives the source tarball with a SHA256
manifest.

Under default untrusted-config hardening (C<SEC-03>), only C<-D> variable
definitions, C<-G>, C<-A>, C<-T>, C<-Wno-dev>, and C<-Wdev> are allowed, and
dangerous script/toolchain/compiler/launcher variables
(C<CMAKE_MAKE_PROGRAM>, C<CMAKE_PROJECT_*INCLUDE*>, C<CMAKE_*_COMPILER*>,
C<CMAKE_*_LAUNCHER*>, C<CMAKE_TOOLCHAIN_FILE>, C<CMAKE_COMMAND>) are refused
unless C<--trust-config> (C<< trust_config => 1 >>) is enabled.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $builder->builder_name >>

Returns C<'cmake'>.

=item C<< $builder->is_built( $spec, $base_dir ) >>

Returns C<1> if C<E<lt>base_dirE<gt>/E<lt>idE<gt>/build/.build_ok> exists or
any configured target executable is found via
L<AI::SaveTheModels::Builder::Command/resolve_build_binary>; otherwise C<0>.

=item C<< $builder->install( $spec, $base_dir, %opts ) >>

Validates tools, C<repo>, C<cmake> flags, and C<env>, synchronizes the Git
repository, runs C<cmake -S ... -B ...> and
C<cmake --build ... --config Release -j E<lt>jobsE<gt>>, writes
C<build/.build_ok>, and optionally archives the source tree. Returns a hashref
with C<ok>, C<skipped>, C<id>, C<build_dir>, and optional C<archived>.

=item C<< $builder->archive( $spec, $base_dir, %opts ) >>

Delegates to L<AI::SaveTheModels::Builder::Command/archive_git_source> to
archive the repository HEAD into C<archive_dir>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing unsafe CMake variable 'E<lt>varE<gt>' from config (pass --trust-config to allow).>

Thrown when a C<-D> definition sets a script, compiler, launcher, or toolchain
variable while C<trust_config> is false (C<SEC-03>).

=item C<ERROR: Refusing unsafe CMake flag 'E<lt>tokE<gt>' from config (pass --trust-config to allow).>

Thrown when C<cmake> contains an argument outside the default-deny allowlist
while C<trust_config> is false (C<SEC-03>).

=item C<ERROR: CMake option 'E<lt>flagE<gt>' requires a value.>

Thrown when C<-G>, C<-A>, or C<-T> lacks a following value token.

=item C<ERROR: 'git' not found for building 'E<lt>idE<gt>'.> / C<ERROR: 'cmake' not found for building 'E<lt>idE<gt>'.>

Thrown when required build tools are absent from C<PATH>.

=item C<ERROR: Engine 'E<lt>idE<gt>' (cmake) requires 'repo'.>

Thrown when C<< $spec->repo >> is empty or undefined.

=item C<ERROR: CMake configure failed for 'E<lt>idE<gt>': E<lt>stderrE<gt>> / C<ERROR: CMake build failed for 'E<lt>idE<gt>': E<lt>stderrE<gt>>

Thrown when either C<cmake> subprocess exits non-zero.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<< $spec->env >> subject to
L<AI::SaveTheModels::Builder::Command/validate_engine_env>, which blocks
sensitive overrides (such as C<CMAKE_*>, C<PATH>, C<LD_*>, proxies, and TLS
variables) unless C<--trust-config> is set.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Spec>.

=item *

CPAN modules: L<Moo>.

=item *

Distribution modules: L<AI::SaveTheModels::Builder::Command>,
L<AI::SaveTheModels::Platform>, L<AI::SaveTheModels::Role::Builder>,
L<AI::SaveTheModels::Security>.

=item *

External tools: C<git> and C<cmake> (plus optional C<gmake> on BSD).

=back

=head1 INCOMPATIBILITIES

None reported. On BSD systems, C<gmake> is automatically passed via
C<-DCMAKE_MAKE_PROGRAM=...> when available and not already specified.

=head1 BUGS AND LIMITATIONS

None known.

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

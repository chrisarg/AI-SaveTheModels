package AI::SaveTheModels::Builder::Make;
# ABSTRACT: GNU Make / gmake engine builder (BSD-aware)

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Command qw(archive_git_source git_sync run_cmd validate_engine_env);
use AI::SaveTheModels::Platform         qw(detect_jobs find_tool is_bsd);
use AI::SaveTheModels::Security
  qw(assert_safe_arg assert_safe_cmd_args atomic_write_raw sanitize_print);

with 'AI::SaveTheModels::Role::Builder';

=for portability
On BSD platforms, `make` is BSD make rather than GNU make, so `install`
automatically selects `gmake` when `is_bsd()` is true and `gmake` is found
in `PATH`, falling back to `make` otherwise.

=cut

=for security
`_validate_make_args` enforces a default-deny allowlist on `make_args` and
`targets` from untrusted configs (`SEC-03`): only safe boolean flags (`-k`,
`-s`/`--silent`/`--quiet`, `-B`/`--always-make`, `-n`/`--dry-run`) and
`VAR=VALUE` overrides outside the toolchain/shell blocklist (`SHELL`, `MAKE*`,
`CC`, `CXX`, `LD*`, `AR`, `AS`, `RANLIB`, `CPP`, `PATH`) are permitted, and
targets must match `[A-Za-z0-9][A-Za-z0-9._-]*` unless `trust_config`
(`--trust-config`) is explicitly set.

=cut

# Security invariant (SEC-03): Block makefile/directory/eval/shell override arguments
# from untrusted configs unless --trust-config is explicitly enabled.
my $UNSAFE_MAKE_VAR_RE = qr/\A(?:SHELL|MAKE.*|CC|CXX|LD.*|AR|AS|RANLIB|CPP|PATH)\z/ia;

#-----------------------------------------------------------------------------
# Purpose : Validate Make arguments and target names from engine configuration
#           against the default-deny policy unless `trust_config` is enabled.
# Args    : $args_ref    - Optional ArrayRef of Make CLI arguments/assignments.
#           $targets_ref - Optional ArrayRef of Make target names.
#           %opts        - Optional named arguments:
#                          trust_config => Bool (skip allowlist when true)
# Returns : Two-element list `( \@args, \@targets )`.
# Throws  : Dies on unsafe argument bytes, unsafe target name, disallowed Make
#           flag/argument, or blocked variable override when untrusted.
#-----------------------------------------------------------------------------
sub _validate_make_args ( $args_ref, $targets_ref, %opts ) {
    my @args    = @{ $args_ref    // [] };
    my @targets = @{ $targets_ref // [] };
    assert_safe_cmd_args( @args, @targets );
    for my $t (@targets) {
        assert_safe_arg( $t, 'make target' );
        if ( !$opts{trust_config} && $t !~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/a )
        {    # /a: ASCII-only target chars
            die "ERROR: Refusing unsafe Make target '"
              . sanitize_print($t)
              . "' from config (pass --trust-config to allow).\n";
        }
    }
    return ( \@args, \@targets ) if $opts{trust_config};

    my %safe_flags = map { $_ => 1 } qw(-k -s --silent --quiet -B --always-make -n --dry-run);
    for my $arg (@args) {
        next if $safe_flags{$arg};
        if ( $arg =~ /\A([A-Za-z_][A-Za-z0-9_]*)=(.*)\z/sa ) {
            my $var = $1;
            if ( $var =~ $UNSAFE_MAKE_VAR_RE ) {
                die "ERROR: Refusing unsafe Make variable '"
                  . sanitize_print($var)
                  . "' from config (pass --trust-config to allow).\n";
            }
            next;
        }
        die "ERROR: Refusing unsafe Make argument '"
          . sanitize_print($arg)
          . "' from config (pass --trust-config to allow).\n";
    }
    return ( \@args, \@targets );
}

# Role::Builder canonical identifier accessor.
sub builder_name ($self) { return 'make'; }

#-----------------------------------------------------------------------------
# Purpose : Check whether the Make build completion stamp exists.
# Args    : $self     - AI::SaveTheModels::Builder::Make instance.
#           $spec     - Engine specification object providing `id`.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if `.build_ok` exists, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_built ( $self, $spec, $base_dir ) {
    my $src_dir = File::Spec->catdir( $base_dir, $spec->id );
    return -f File::Spec->catfile( $src_dir, '.build_ok' ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Sync the Git repository, run `gmake`/`make` with validated args
#           and targets, write `.build_ok`, and optionally archive sources.
# Args    : $self     - AI::SaveTheModels::Builder::Make instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
#           %opts     - Optional named arguments (`resume`, `jobs`, `retries`,
#                       `capture`, `trust_config`, `archive_engines`,
#                       `archive_dir`).
# Returns : HashRef with keys `ok`, `skipped`, `id`, `build_dir`, and optional
#           `archived`.
# Throws  : Dies if `git`/`make`/`gmake` is missing, `repo` is unset, args/env/
#           targets fail validation, `git_sync` fails, or Make fails.
#-----------------------------------------------------------------------------
sub install ( $self, $spec, $base_dir, %opts ) {
    my $id      = $spec->id;
    my $src_dir = File::Spec->catdir( $base_dir, $id );

    # Phase 1: Honor --resume stamp and locate git plus gmake/make.
    return { ok => 1, skipped => 1, id => $id, build_dir => $src_dir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    find_tool('git') or die "ERROR: 'git' not found for building '$id'.\n";
    my $make_tool = ( is_bsd() && find_tool('gmake') ) ? 'gmake' : 'make';
    find_tool($make_tool) or die "ERROR: '$make_tool' not found for building '$id'.\n";

    my $repo = $spec->repo
      or die "ERROR: Engine '$id' (make) requires 'repo'.\n";

    # Phase 2: Validate config-supplied Make args, targets, and environment.
    my ( $make_args, $targets )
      = _validate_make_args( $spec->make_args, $spec->targets,
        trust_config => $opts{trust_config}, );
    validate_engine_env( $spec->env, trust_config => $opts{trust_config} );

    # Phase 3: Sync HTTPS Git source tree and execute Make build.
    git_sync(
        $repo, $src_dir,
        rev       => $spec->rev,
        recursive => $spec->recursive,
        retries   => $opts{retries} // 3,
        capture   => $opts{capture} // 0,
    );

    my $jobs = int( $opts{jobs} // detect_jobs() );
    $jobs = 1 if $jobs < 1;

    my @cmd = ( $make_tool, '-j', "$jobs", @$make_args, @$targets );
    my $res = run_cmd(
        \@cmd,
        cwd          => $src_dir,
        env          => $spec->env,
        trust_config => $opts{trust_config},
        capture      => $opts{capture} // 0,
    );
    die "ERROR: $make_tool failed for '$id': $res->{stderr}\n" unless $res->{ok};

    # Phase 4: Write completion stamp and optional source archive.
    atomic_write_raw( File::Spec->catfile( $src_dir, '.build_ok' ), "ok\n" );

    my $archived;
    if ( $spec->archive_source || $opts{archive_engines} ) {
        $archived = $self->archive( $spec, $base_dir, %opts );
    }

    return { ok => 1, skipped => 0, id => $id, build_dir => $src_dir, archived => $archived };
}

#-----------------------------------------------------------------------------
# Purpose : Archive the engine's Git HEAD into a `.tar.gz` bundle with SHA256
#           manifest metadata.
# Args    : $self     - AI::SaveTheModels::Builder::Make instance.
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

AI::SaveTheModels::Builder::Make - GNU Make / gmake engine builder

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Builder::Make> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Builder::Make;

    my $builder = AI::SaveTheModels::Builder::Make->new;
    my $res     = $builder->install(
        $engine_spec,
        $engines_dir,
        resume       => 1,
        trust_config => 0,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Builder::Make> implements
L<AI::SaveTheModels::Role::Builder> for repositories built with GNU Make. It
synchronizes source code strictly over HTTPS via
L<AI::SaveTheModels::Builder::Command/git_sync>, prefers C<gmake> on BSD
systems, runs shell-free C<make>/C<gmake>, writes a C<.build_ok> stamp for
C<--resume>, and supports offline source archival.

Under default untrusted-config hardening (C<SEC-03>), only safe flags (C<-k>,
C<-s>, C<--silent>, C<--quiet>, C<-B>, C<--always-make>, C<-n>, C<--dry-run>)
and non-sensitive C<VAR=VALUE> assignments are accepted; toolchain/shell
variables (C<SHELL>, C<MAKE*>, C<CC>, C<CXX>, C<LD*>, C<AR>, C<AS>, C<RANLIB>,
C<CPP>, C<PATH>), makefile/directory/eval flags, and non-alphanumeric target
names are refused unless C<--trust-config> (C<< trust_config => 1 >>) is set.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $builder->builder_name >>

Returns C<'make'>.

=item C<< $builder->is_built( $spec, $base_dir ) >>

Returns C<1> if C<E<lt>base_dirE<gt>/E<lt>idE<gt>/.build_ok> exists, C<0>
otherwise.

=item C<< $builder->install( $spec, $base_dir, %opts ) >>

Validates tools, C<repo>, C<make_args>, C<targets>, and C<env>, syncs the Git
repository, runs C<gmake>/C<make -j E<lt>jobsE<gt>>, writes C<.build_ok>, and
optionally archives the source tree. Returns a hashref with C<ok>, C<skipped>,
C<id>, C<build_dir>, and optional C<archived>.

=item C<< $builder->archive( $spec, $base_dir, %opts ) >>

Delegates to L<AI::SaveTheModels::Builder::Command/archive_git_source> to
archive the repository HEAD into C<archive_dir>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing unsafe Make argument 'E<lt>tokE<gt>' from config (pass --trust-config to allow).>

Thrown when C<make_args> contains an argument outside the default-deny
allowlist while C<trust_config> is false (C<SEC-03>).

=item C<ERROR: Refusing unsafe Make variable 'E<lt>varE<gt>' from config (pass --trust-config to allow).>

Thrown when C<make_args> attempts to override a blocked toolchain/shell
variable while C<trust_config> is false (C<SEC-03>).

=item C<ERROR: Refusing unsafe Make target 'E<lt>tokE<gt>' from config (pass --trust-config to allow).>

Thrown when a Make target contains characters outside
C<[A-Za-z0-9._-]> (or does not start with an ASCII alphanumeric) while
C<trust_config> is false (C<SEC-03>).

=item C<ERROR: 'git' not found for building 'E<lt>idE<gt>'.> / C<ERROR: 'make'/'gmake' not found for building 'E<lt>idE<gt>'.>

Thrown when required build tools are absent from C<PATH>.

=item C<ERROR: Engine 'E<lt>idE<gt>' (make) requires 'repo'.>

Thrown when C<< $spec->repo >> is empty or undefined.

=item C<ERROR: E<lt>make_toolE<gt> failed for 'E<lt>idE<gt>': E<lt>stderrE<gt>>

Thrown when C<make> or C<gmake> exits non-zero.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<< $spec->env >> subject to
L<AI::SaveTheModels::Builder::Command/validate_engine_env>, which blocks
sensitive overrides (such as C<MAKE*>, C<PATH>, C<LD_*>, proxies, and TLS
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

External tools: C<git> and C<make> (or C<gmake> on BSD).

=back

=head1 INCOMPATIBILITIES

None reported. Automatically prefers C<gmake> over BSD C<make> on BSD
platforms when available.

=head1 BUGS AND LIMITATIONS

Readiness in C<is_built> checks only the C<.build_ok> marker file and does
not re-verify compiled outputs.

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

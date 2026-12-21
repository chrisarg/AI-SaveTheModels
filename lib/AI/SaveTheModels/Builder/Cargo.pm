package AI::SaveTheModels::Builder::Cargo;
# ABSTRACT: Rust cargo build --release engine builder

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Command qw(archive_git_source git_sync run_cmd validate_engine_env);
use AI::SaveTheModels::Platform         qw(detect_jobs find_tool);
use AI::SaveTheModels::Security
  qw(assert_safe_arg assert_safe_cmd_args atomic_write_raw sanitize_print);

with 'AI::SaveTheModels::Role::Builder';

=for security
By default, `_validate_cargo_flags` allowlists only safe feature/target/binary
selection flags (`--locked`, `--frozen`, `--offline`, `--no-default-features`,
`--all-features`, `--features`/`-F`, `--bin`, `--package`/`-p`, `--target`).
Flags that redirect configuration, nightly compiler behavior, or build paths
(such as `--config`, `-Z`, `--out-dir`, `--target-dir`, `--manifest-path`) are
refused unless `trust_config` (`--trust-config`) is explicitly set (`SEC-03`).

=cut

# Security invariant (SEC-03): Restrict cargo_flags from untrusted configs to safe
# build selection options (blocking --config, -Z, --out-dir, --target-dir, --manifest-path).
#-----------------------------------------------------------------------------
# Purpose : Validate Cargo flags from engine configuration against the
#           default-deny allowlist unless `trust_config` is enabled.
# Args    : $flags_ref - Optional ArrayRef of Cargo CLI flags.
#           %opts      - Optional named arguments:
#                        trust_config => Bool (skip allowlist when true)
# Returns : List of validated Cargo flag strings.
# Throws  : Dies on unsafe argument bytes, missing option value, or disallowed
#           Cargo flag when `trust_config` is false.
#-----------------------------------------------------------------------------
sub _validate_cargo_flags ( $flags_ref, %opts ) {
    my @flags = @{ $flags_ref // [] };
    assert_safe_cmd_args(@flags);
    return @flags if $opts{trust_config};

    my %bool_ok = map { $_ => 1 } qw(
      --locked --frozen --offline --no-default-features --all-features
    );
    my %val_ok = map { $_ => 1 } qw(
      --features -F --bin --package -p --target
    );

    my $i = 0;
    while ( $i < @flags ) {
        my $f = $flags[$i];
        if ( $bool_ok{$f} ) {
            $i++;
            next;
        }
        if ( $val_ok{$f} ) {
            die "ERROR: Cargo option '$f' requires a value.\n" if $i + 1 >= @flags;
            assert_safe_arg( $flags[ $i + 1 ], "cargo $f value" );
            $i += 2;
            next;
        }
        if ( $f =~ /\A(--(?:features|bin|package|target))=(.+)\z/sa )
        {    # /sa: single-line dot, ASCII keys
            assert_safe_arg( $2, "cargo $1 value" );
            $i++;
            next;
        }
        die "ERROR: Refusing unsafe Cargo flag '"
          . sanitize_print($f)
          . "' from config (pass --trust-config to allow).\n";
    }
    return @flags;
}

# Role::Builder canonical identifier accessor.
sub builder_name ($self) { return 'cargo'; }

#-----------------------------------------------------------------------------
# Purpose : Check whether the Cargo build completion stamp exists.
# Args    : $self     - AI::SaveTheModels::Builder::Cargo instance.
#           $spec     - Engine specification object providing `id`.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if `target/.build_ok` exists, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_built ( $self, $spec, $base_dir ) {
    my $src_dir = File::Spec->catdir( $base_dir, $spec->id );
    return -f File::Spec->catfile( $src_dir, 'target', '.build_ok' ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Synchronize the Git repository, compile via `cargo build --release`,
#           write the `.build_ok` stamp, and optionally archive sources.
# Args    : $self     - AI::SaveTheModels::Builder::Cargo instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
#           %opts     - Optional named arguments (`resume`, `jobs`, `retries`,
#                       `capture`, `trust_config`, `archive_engines`,
#                       `archive_dir`).
# Returns : HashRef with keys `ok`, `skipped`, `id`, `build_dir`, and optional
#           `archived`.
# Throws  : Dies if `git`/`cargo` is missing, `repo` is unset, flags or env
#           fail validation, `git_sync` fails, or `cargo build` fails.
#-----------------------------------------------------------------------------
sub install ( $self, $spec, $base_dir, %opts ) {
    my $id      = $spec->id;
    my $src_dir = File::Spec->catdir( $base_dir, $id );

    # Phase 1: Honor --resume stamp and verify toolchain prerequisites.
    return { ok => 1, skipped => 1, id => $id, build_dir => $src_dir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    find_tool('git')   or die "ERROR: 'git' not found for building '$id'.\n";
    find_tool('cargo') or die "ERROR: 'cargo' not found for building '$id'.\n";

    my $repo = $spec->repo
      or die "ERROR: Engine '$id' (cargo) requires 'repo'.\n";

    # Phase 2: Validate config-supplied Cargo flags and environment overrides.
    my @cargo_flags
      = _validate_cargo_flags( $spec->cargo_flags, trust_config => $opts{trust_config} );
    validate_engine_env( $spec->env, trust_config => $opts{trust_config} );

    # Phase 3: Sync HTTPS Git source tree and execute release compilation.
    git_sync(
        $repo, $src_dir,
        rev       => $spec->rev,
        recursive => $spec->recursive,
        retries   => $opts{retries} // 3,
        capture   => $opts{capture} // 0,
    );

    my $jobs = int( $opts{jobs} // detect_jobs() );
    $jobs = 1 if $jobs < 1;

    my @cmd = ( 'cargo', 'build', '--release', '-j', "$jobs", @cargo_flags );
    my $res = run_cmd(
        \@cmd,
        cwd          => $src_dir,
        env          => $spec->env,
        trust_config => $opts{trust_config},
        capture      => $opts{capture} // 0,
    );
    die "ERROR: cargo build failed for '$id': $res->{stderr}\n" unless $res->{ok};

    # Phase 4: Record completion stamp and optional source archive.
    atomic_write_raw( File::Spec->catfile( $src_dir, 'target', '.build_ok' ), "ok\n" );

    my $archived;
    if ( $spec->archive_source || $opts{archive_engines} ) {
        $archived = $self->archive( $spec, $base_dir, %opts );
    }

    return { ok => 1, skipped => 0, id => $id, build_dir => $src_dir, archived => $archived };
}

#-----------------------------------------------------------------------------
# Purpose : Archive the engine's Git HEAD into a `.tar.gz` bundle with SHA256
#           manifest metadata.
# Args    : $self     - AI::SaveTheModels::Builder::Cargo instance.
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

AI::SaveTheModels::Builder::Cargo - Rust Cargo engine builder

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Builder::Cargo> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Builder::Cargo;

    my $builder = AI::SaveTheModels::Builder::Cargo->new;
    my $res     = $builder->install(
        $engine_spec,
        $engines_dir,
        resume       => 1,
        trust_config => 0,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Builder::Cargo> implements
L<AI::SaveTheModels::Role::Builder> for Rust inference engines. It clones or
updates a Git repository strictly over HTTPS via
L<AI::SaveTheModels::Builder::Command/git_sync>, compiles release binaries
using shell-free C<cargo build --release>, writes a C<target/.build_ok> stamp
for C<--resume>, and optionally archives the Git source tarball.

Under default untrusted-config hardening (C<SEC-03>), only safe Cargo build
selection flags are accepted (C<--locked>, C<--frozen>, C<--offline>,
C<--no-default-features>, C<--all-features>, C<--features>/C<-F>, C<--bin>,
C<--package>/C<-p>, C<--target>, and C<--name=value> forms). Flags such as
C<--config>, C<-Z>, C<--out-dir>, C<--target-dir>, or C<--manifest-path> and
sensitive environment variables are rejected unless C<--trust-config>
(C<< trust_config => 1 >>) is supplied.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $builder->builder_name >>

Returns C<'cargo'>.

=item C<< $builder->is_built( $spec, $base_dir ) >>

Returns C<1> if C<E<lt>base_dirE<gt>/E<lt>idE<gt>/target/.build_ok> exists,
C<0> otherwise.

=item C<< $builder->install( $spec, $base_dir, %opts ) >>

Validates tools, C<repo>, C<cargo_flags>, and C<env>, synchronizes the
repository, runs C<cargo build --release -j E<lt>jobsE<gt>>, writes
C<target/.build_ok>, and optionally archives the source tree. Returns a
hashref with C<ok>, C<skipped>, C<id>, C<build_dir>, and optional C<archived>.

=item C<< $builder->archive( $spec, $base_dir, %opts ) >>

Delegates to L<AI::SaveTheModels::Builder::Command/archive_git_source> to
archive the repository HEAD into C<archive_dir>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing unsafe Cargo flag 'E<lt>tokE<gt>' from config (pass --trust-config to allow).>

Thrown when C<cargo_flags> contains a flag outside the default-deny allowlist
while C<trust_config> is false (C<SEC-03>).

=item C<ERROR: Cargo option 'E<lt>flagE<gt>' requires a value.>

Thrown when a value-taking Cargo option appears at the end of C<cargo_flags>
without an argument.

=item C<ERROR: 'git' not found for building 'E<lt>idE<gt>'.> / C<ERROR: 'cargo' not found for building 'E<lt>idE<gt>'.>

Thrown when required build tools are absent from C<PATH>.

=item C<ERROR: Engine 'E<lt>idE<gt>' (cargo) requires 'repo'.>

Thrown when C<< $spec->repo >> is empty or undefined.

=item C<ERROR: cargo build failed for 'E<lt>idE<gt>': E<lt>stderrE<gt>>

Thrown when C<cargo build --release> exits non-zero.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<< $spec->env >> subject to
L<AI::SaveTheModels::Builder::Command/validate_engine_env>, which blocks
sensitive overrides (such as C<RUSTC*>, C<CARGO_*>, C<PATH>, C<LD_*>, proxies,
and TLS variables) unless C<--trust-config> is set.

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

External tools: C<git> and C<cargo>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

Readiness in C<is_built> checks only the C<target/.build_ok> marker file and
does not re-verify that compiled binaries are still present or match a newer
C<rev>.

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

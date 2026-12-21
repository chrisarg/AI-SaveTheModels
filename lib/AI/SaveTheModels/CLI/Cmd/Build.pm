package AI::SaveTheModels::CLI::Cmd::Build;
# ABSTRACT: Build or install configured local inference engines and Python venvs

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Build or install configured inference engines and Python venvs';

use AI::SaveTheModels::Platform qw(detect_jobs);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option engines => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated engine IDs to build (default: all configured)',
);

option skip_build => (
    is  => 'ro',
    doc => 'Skip native (CMake/Cargo/Make/ReleaseBinary/Alien) engines',
);

option skip_python => (
    is  => 'ro',
    doc => 'Skip Python virtual environment provisioning',
);

option jobs => (
    is      => 'ro',
    format  => 'i',
    default => sub { detect_jobs() },
    doc     => 'Parallel compiler threads (default: auto-detected CPU cores)',
);

option resume => (
    is  => 'ro',
    doc => 'Skip engines already marked built (.build_ok / .venv_ok)',
);

option archive => (
    is  => 'ro',
    doc => 'Archive engine source/release tarballs with SHA256 manifests',
);

option fail_fast => (
    is  => 'ro',
    doc => 'Abort immediately on the first failed engine',
);

option verify => (
    is        => 'ro',
    negatable => 1,
    default   => sub {1},
    doc       => 'Require SHA256 digest verification for release_binary engines (default: on)',
);

#-----------------------------------------------------------------------------
# Purpose : Execute configured engine builds and Python venv provisioning,
#           reporting per-engine OK/SKIP/FAIL status.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Build instance.
# Returns : 0 when all requested engines succeed (or are skipped), 1 if any
#           engine fails.
# Throws  : Propagates fatal errors from AI::SaveTheModels::build_engines
#           (including immediate aborts under --fail-fast).
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Dispatch engine build plan with CLI flags translated to API opts.
    my $app = $self->build_app;
    my $res = $app->build_engines(
        engine_ids       => $self->split_csv( $self->engines ),
        skip_build       => $self->skip_build  ? 1 : 0,
        skip_python      => $self->skip_python ? 1 : 0,
        jobs             => $self->jobs,
        resume           => $self->resume    ? 1 : 0,
        archive_engines  => $self->archive   ? 1 : 0,
        fail_fast        => $self->fail_fast ? 1 : 0,
        allow_unverified => $self->verify    ? 0 : 1,  # Invert CLI --verify to API allow_unverified
    );

    # Phase 2: Report built/skipped engines and any recorded failures.
    for my $b ( @{ $res->{built} } ) {
        my $tag = $b->{skipped} ? 'SKIP' : 'OK';
        print "==> [ENGINE $tag] $b->{id}\n";
    }
    if ( %{ $res->{failed_env} } ) {
        for my $id ( sort keys %{ $res->{failed_env} } ) {
            warn "!!  [ENGINE FAIL] $id: $res->{failed_env}{$id}\n";
        }
        return 1;
    }
    return 0;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Build - stm build subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Build> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm build [--engines llama.cpp,strata] [--skip-build] [--skip-python]
              [--jobs 8] [--resume] [--archive] [--fail-fast]
              [--verify | --no-verify]

=head1 DESCRIPTION

Implements C<stm build> to compile or install configured inference engines and
Python virtual environments with optional offline source/tarball archival.

By default, C<release_binary> engines require a pinned 64-hex C<sha256> digest
in C<ai_config.yaml> for supply-chain verification; pass C<--no-verify> to
override explicitly.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--engines LIST>

String. Comma-separated engine IDs to build (default: all configured).

=item C<--skip-build>

Boolean flag (default: off). Skip native (C<cmake>, C<cargo>, C<make>,
C<release_binary>, C<alien>, C<system_tool>) engines.

=item C<--skip-python>

Boolean flag (default: off). Skip Python virtual environment provisioning.

=item C<--jobs N>

Integer. Parallel compiler threads (default: auto-detected CPU cores via
C<detect_jobs()>).

=item C<--resume>

Boolean flag (default: off). Skip engines already marked built (C<.build_ok> /
C<.venv_ok>).

=item C<--archive>

Boolean flag (default: off). Archive engine source/release tarballs into
C<< <dir>/archives/ >> with SHA256 manifests.

=item C<--fail-fast>

Boolean flag (default: off). Abort immediately on the first failed engine.

=item C<--verify> / C<--no-verify>

Negatable boolean flag (default: on / C<1>). Require SHA256 digest verification
for C<release_binary> engines. Passing C<--no-verify> sets
C<< allow_unverified => 1 >>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Invokes C<< $app->build_engines >>, prints per-engine C<OK>/C<SKIP> lines and
failure warnings, and returns C<0> on success or C<1> if any engine failed.

=back

=head1 DIAGNOSTICS

=over 4

=item C<!!  [ENGINE FAIL] E<lt>idE<gt>: E<lt>errorE<gt>>

Printed to C<STDERR> for each failed engine before returning exit code C<1>.

=item C<ERROR: Engine 'E<lt>idE<gt>' (release_binary) requires a 64-hex 'sha256' digest in ai_config.yaml for supply-chain verification (pass --no-verify to override).>

Emitted when a C<release_binary> engine lacks a pinned digest and
C<--no-verify> was not supplied.

=item C<ERROR: Refusing sensitive engine environment variable 'E<lt>keyE<gt>' from config (pass --trust-config to allow).>

Emitted when config-driven build environment overrides or unsafe build flags
are rejected without global C<--trust-config>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads engine definitions from C<ai_config.yaml> (see C<--config>). Global
C<--trust-config> governs whether sensitive environment overrides, unsafe
CMake/Cargo/Make flags, and URL/VCS/local-path pip specs are permitted.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>,
L<AI::SaveTheModels::Platform>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

None reported.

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

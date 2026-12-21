package AI::SaveTheModels::CLI::Cmd::Pull;
# ABSTRACT: Build engines (optional, non-fatal) and download/SHA256-verify model weights

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc =>
  'Download and SHA256-verify model weights (with optional non-fatal engine setup)';

use AI::SaveTheModels::Platform qw(detect_jobs);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub {'all'},
    doc     => 'Comma-separated model tiers to pull (default: all)',
);

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated specific model IDs to pull (overrides --tiers)',
);

option parallel => (
    is      => 'ro',
    format  => 'i',
    default => sub {1},
    doc     => 'Concurrent download workers (default: 1)',
);

option jobs => (
    is      => 'ro',
    format  => 'i',
    default => sub { detect_jobs() },
    doc     => 'Parallel compiler threads for engine builds',
);

option skip_build => (
    is  => 'ro',
    doc => 'Skip native engine builds',
);

option skip_python => (
    is  => 'ro',
    doc => 'Skip Python venv provisioning',
);

option skip_models => (
    is  => 'ro',
    doc => 'Skip model weight downloads',
);

option resume => (
    is  => 'ro',
    doc => 'Resume mode: skip built engines/venvs and fast-skip cached verified files',
);

option verify => (
    is        => 'ro',
    negatable => 1,
    default   => sub {1},
    doc       => 'Enable/disable SHA256 verification during download (default: on)',
);

option progress => (
    is        => 'ro',
    negatable => 1,
    doc       => 'Enable/disable live ANSI progress dashboard',
);

option retries => (
    is      => 'ro',
    format  => 'i',
    default => sub {5},
    doc     => 'Max inline retry attempts per file (default: 5)',
);

option retry_passes => (
    is      => 'ro',
    format  => 'i',
    default => sub {2},
    doc     => 'End-of-batch cooldown retry passes (default: 2)',
);

option retry_wait => (
    is      => 'ro',
    format  => 'i',
    default => sub {30},
    doc     => 'Cooldown seconds before each end-of-batch retry pass (default: 30)',
);

option fail_fast => (
    is  => 'ro',
    doc => 'Abort immediately on first engine or download failure',
);

option archive_engines => (
    is  => 'ro',
    doc => 'Archive engine source/release tarballs with SHA256 manifests',
);

=for architecture
Thin CLI adapter over `AI::SaveTheModels::pull`, which orchestrates three
sequential stages: (1) native engine builds, (2) Python venv provisioning, and
(3) parallel resumable weight downloads with incremental SHA256 verification.
Stages 1 and 2 are intentionally non-fatal by default (unless `--fail-fast` is
passed) so weights-only archival succeeds even on hosts lacking compilers,
while still reporting `failed_env` warnings and a non-zero exit code when any
environment stage fails.

=cut

#-----------------------------------------------------------------------------
# Purpose : Execute the three-stage stm pull workflow (engines, Python venv,
#           model downloads/verification) and print consolidated warnings.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Pull instance.
# Returns : Exit code from AI::SaveTheModels::pull (0 on clean success, 1 on
#           environment or model failure, 130/143 on signal interruption).
# Throws  : Propagates fatal errors under --fail-fast or invalid options.
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Translate CLI options into AI::SaveTheModels::pull arguments.
    my $app = $self->build_app;
    my $res = $app->pull(
        tiers           => $self->split_csv( $self->tiers ),
        models          => $self->split_csv( $self->models ),
        parallel        => $self->parallel,
        jobs            => $self->jobs,
        skip_build      => $self->skip_build  ? 1 : 0,
        skip_python     => $self->skip_python ? 1 : 0,
        skip_models     => $self->skip_models ? 1 : 0,
        resume          => $self->resume      ? 1 : 0,
        verify          => $self->verify      ? 1 : 0,
        retries         => $self->retries,
        retry_passes    => $self->retry_passes,
        retry_wait      => $self->retry_wait,
        fail_fast       => $self->fail_fast       ? 1 : 0,
        archive_engines => $self->archive_engines ? 1 : 0,
        # Forward progress only when explicitly supplied so API keeps TTY auto-detection.
        ( defined $self->progress ? ( progress => $self->progress ? 1 : 0 ) : () ),
    );

    # Phase 2: Emit consolidated environment and model failure summaries.
    if ( %{ $res->{failed_env} } ) {
        warn "WARNING: Environment stage failure(s):\n";
        for my $k ( sort keys %{ $res->{failed_env} } ) {
            warn "  - $k: $res->{failed_env}{$k}\n";
        }
    }
    if ( %{ $res->{failed_models} } ) {
        warn "WARNING: Failed model(s):\n";
        for my $k ( sort keys %{ $res->{failed_models} } ) {
            warn "  - $k: $res->{failed_models}{$k}\n";
        }
    }

    if ( $res->{ok} ) {
        print "==> Pull completed cleanly. Weights stored in: " . $app->models_dir . "\n"
          unless $self->effective_quiet;
    }
    return $res->{exit_code};
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Pull - stm pull subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Pull> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm pull [--tiers sweetspot] [--skip-build --skip-python]
             [--parallel 4] [--resume] [--no-progress]

=head1 DESCRIPTION

Implements C<stm pull> for non-fatal engine provisioning (unless
C<--fail-fast>) followed by parallel resumable weight downloads and SHA256
verification.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--tiers LIST>

String. Comma-separated model tiers to pull (default: C<all>).

=item C<--models LIST>

String. Comma-separated specific model IDs to pull (overrides C<--tiers>).

=item C<--parallel N>

Integer. Concurrent download workers (default: C<1>; clamped C<< <= 32 >> on
Windows).

=item C<--jobs N>

Integer. Parallel compiler threads for engine builds (default: auto-detected
CPU cores via C<detect_jobs()>).

=item C<--skip-build>

Boolean flag (default: off). Skip native engine builds.

=item C<--skip-python>

Boolean flag (default: off). Skip Python virtual environment provisioning.

=item C<--skip-models>

Boolean flag (default: off). Skip model weight downloads.

=item C<--resume>

Boolean flag (default: off). Skip built engines/venvs, resume C<.part> files,
and fast-skip cached verified files via C<.verified_hashes.json>.

=item C<--verify> / C<--no-verify>

Negatable boolean flag (default: on / C<1>). Enable or disable SHA256
verification during download (and pinned C<sha256> enforcement for
C<release_binary> engines).

=item C<--progress> / C<--no-progress>

Negatable boolean flag (default: auto-detected on ANSI TTYs). Enable or disable
the live ANSI multi-worker progress dashboard.

=item C<--retries N>

Integer. Max inline retry attempts per file (default: C<5>).

=item C<--retry-passes N>

Integer. End-of-batch cooldown retry passes (default: C<2>; C<0> disables).

=item C<--retry-wait SEC>

Integer. Cooldown seconds before each end-of-batch retry pass (default: C<30>).

=item C<--fail-fast>

Boolean flag (default: off). Abort immediately on first engine, resolution, or
download failure.

=item C<--archive-engines>

Boolean flag (default: off). Archive engine source/release tarballs into
C<< <dir>/archives/ >> with SHA256 manifests.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Calls C<< $app->pull >>, prints environment and model failure summaries to
C<STDERR>, emits completion status unless C<--quiet>, and returns
C<< $res->{exit_code} >>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<WARNING: Environment stage failure(s):>

Printed when Stage 1 (native builds) or Stage 2 (Python venv) fails.

=item C<WARNING: Failed model(s):>

Printed when one or more model resolutions or downloads fail.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<ai_config.yaml>, updates C<< <dir>/.installed_catalog.json >> and
C<< <models-dir>/.verified_hashes.json >>, and honors C<HF_TOKEN> (scoped
strictly to C<https://huggingface.co>) and global C<--trust-config>.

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

On Windows, C<--parallel> is clamped to at most C<32> concurrent workers.

=head1 BUGS AND LIMITATIONS

Engine and Python build failures are non-fatal by default so archival weight
pulls can complete; pass C<--fail-fast> to abort immediately.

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

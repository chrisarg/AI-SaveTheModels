package AI::SaveTheModels::CLI::Cmd::Pull;
# ABSTRACT: Build engines (optional, non-fatal) and download/SHA256-verify model weights

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Download and SHA256-verify model weights (with optional non-fatal engine setup)';

use AI::SaveTheModels::Platform qw(detect_jobs);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub { 'all' },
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
    default => sub { 1 },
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
    default   => sub { 1 },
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
    default => sub { 5 },
    doc     => 'Max inline retry attempts per file (default: 5)',
);

option retry_passes => (
    is      => 'ro',
    format  => 'i',
    default => sub { 2 },
    doc     => 'End-of-batch cooldown retry passes (default: 2)',
);

option retry_wait => (
    is      => 'ro',
    format  => 'i',
    default => sub { 30 },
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

sub run ($self) {
    my $app = $self->build_app;
    my $res = $app->pull(
        tiers           => $self->split_csv( $self->tiers ),
        models          => $self->split_csv( $self->models ),
        parallel        => $self->parallel,
        jobs            => $self->jobs,
        skip_build      => $self->skip_build ? 1 : 0,
        skip_python     => $self->skip_python ? 1 : 0,
        skip_models     => $self->skip_models ? 1 : 0,
        resume          => $self->resume ? 1 : 0,
        verify          => $self->verify ? 1 : 0,
        retries         => $self->retries,
        retry_passes    => $self->retry_passes,
        retry_wait      => $self->retry_wait,
        fail_fast       => $self->fail_fast ? 1 : 0,
        archive_engines => $self->archive_engines ? 1 : 0,
        ( defined $self->progress ? ( progress => $self->progress ? 1 : 0 ) : () ),
    );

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

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Pull - stm pull subcommand

=head1 DESCRIPTION

Implements C<stm pull> for non-fatal engine provisioning (unless
C<--fail-fast>) followed by parallel resumable weight downloads and SHA256
verification.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

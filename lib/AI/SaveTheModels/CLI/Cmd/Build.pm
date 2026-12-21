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
    default   => sub { 1 },
    doc       => 'Require SHA256 digest verification for release_binary engines (default: on)',
);

sub run ($self) {
    my $app = $self->build_app;
    my $res = $app->build_engines(
        engine_ids       => $self->split_csv( $self->engines ),
        skip_build       => $self->skip_build ? 1 : 0,
        skip_python      => $self->skip_python ? 1 : 0,
        jobs             => $self->jobs,
        resume           => $self->resume ? 1 : 0,
        archive_engines  => $self->archive ? 1 : 0,
        fail_fast        => $self->fail_fast ? 1 : 0,
        allow_unverified => $self->verify ? 0 : 1,
    );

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

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Build - stm build subcommand

=head1 DESCRIPTION

Implements C<stm build> to compile or install configured inference engines and
Python virtual environments with optional offline source/tarball archival.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

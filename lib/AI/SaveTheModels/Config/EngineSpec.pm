package AI::SaveTheModels::Config::EngineSpec;
# ABSTRACT: Immutable inference engine and builder specification value object

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(ArrayRef Bool HashRef Maybe Str);
use AI::SaveTheModels::Types qw(BuilderKind HttpsUrl OptionalSha256Hex SafeEngineId);

has id => (
    is       => 'ro',
    isa      => SafeEngineId,
    required => 1,
);

has driver => (
    is      => 'ro',
    isa     => Str,
    default => sub { 'Generic' },
);

has builder => (
    is      => 'ro',
    isa     => BuilderKind,
    default => sub { 'cmake' },
);

has repo => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub { undef },
);

has rev => (
    is      => 'ro',
    isa     => Str,
    default => sub { '' },
);

has recursive => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
);

has cmake => (
    is      => 'ro',
    isa     => ArrayRef [Str],
    default => sub { [] },
);

has targets => (
    is      => 'ro',
    isa     => ArrayRef [Str],
    default => sub { [] },
);

has cargo_flags => (
    is      => 'ro',
    isa     => ArrayRef [Str],
    default => sub { [] },
);

has make_args => (
    is      => 'ro',
    isa     => ArrayRef [Str],
    default => sub { [] },
);

has release_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub { undef },
);

has sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub { '' },
);

has binary => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has alien_module => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has launch_template => (
    is      => 'ro',
    isa     => ArrayRef [Str],
    default => sub { [] },
);

# PythonVenv builder options
has venv_name => (
    is      => 'ro',
    isa     => SafeEngineId,
    default => sub { 'venv' },
);

has index_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub { undef },
);

has torch_pkgs => (
    is      => 'ro',
    isa     => ArrayRef [Str],
    default => sub { [] },
);

has extra_pkgs => (
    is      => 'ro',
    isa     => ArrayRef [Str],
    default => sub { [] },
);

has use_uv => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
);

has archive_source => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
);

has env => (
    is      => 'ro',
    isa     => HashRef [Str],
    default => sub { {} },
);

=head1 NAME

AI::SaveTheModels::Config::EngineSpec - Engine and builder configuration specification

=head1 DESCRIPTION

Immutable L<Moo> value object describing a local inference engine or runtime
environment (CMake, Cargo, Make, ReleaseBinary, PythonVenv, Alien, SystemTool,
or Generic).

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

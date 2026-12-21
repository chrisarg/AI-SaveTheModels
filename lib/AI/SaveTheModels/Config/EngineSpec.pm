package AI::SaveTheModels::Config::EngineSpec;
# ABSTRACT: Immutable inference engine and builder specification value object

use v5.36;

# VERSION

use Moo;
use Types::Standard          qw(ArrayRef Bool HashRef Maybe Str);
use AI::SaveTheModels::Types qw(BuilderKind HttpsUrl OptionalSha256Hex SafeEngineId);

=for architecture
EngineSpec is the unified immutable value object backing both v1 (`infra:` /
`python:`) and v2 (`engines:`) YAML declarations normalized by Config::Loader.
All syntactic safety checks (engine identifier characters, HTTPS-only URLs,
builder enum values, and optional 64-hex SHA-256 digests) are delegated to
AI::SaveTheModels::Types at construction time, while build-time semantic checks
(such as sensitive environment overrides or unsafe compiler flags) live in the
respective Builder::* classes under SEC-03.

=cut

# Core engine identity, driver selection, and builder dispatch attributes.
has id => (
    is       => 'ro',
    isa      => SafeEngineId,
    required => 1,
);

has driver => (
    is      => 'ro',
    isa     => Str,
    default => sub {'Generic'},
);

has builder => (
    is      => 'ro',
    isa     => BuilderKind,
    default => sub {'cmake'},
);

has repo => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub {undef},
);

has rev => (
    is      => 'ro',
    isa     => Str,
    default => sub {''},
);

has recursive => (
    is      => 'ro',
    isa     => Bool,
    default => sub {0},
);

# Source-tree build options (CMake, Cargo, and Make builders).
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

# Prebuilt binary, Alien::*, and Generic launcher options.
has release_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub {undef},
);

has sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub {''},
);

has binary => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

has alien_module => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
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
    default => sub {'venv'},
);

has index_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub {undef},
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
    default => sub {0},
);

# Archival and subprocess environment override options.
has archive_source => (
    is      => 'ro',
    isa     => Bool,
    default => sub {0},
);

has env => (
    is      => 'ro',
    isa     => HashRef [Str],
    default => sub { {} },
);

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Config::EngineSpec - Immutable inference engine and builder specification value object

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Config::EngineSpec>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Config::EngineSpec;

    my $engine = AI::SaveTheModels::Config::EngineSpec->new(
        id      => 'llama.cpp',
        driver  => 'LlamaCpp',
        builder => 'cmake',
        repo    => 'https://github.com/ggml-org/llama.cpp.git',
        cmake   => ['-DGGML_CUDA=ON'],
        targets => ['llama-server'],
    );

    say $engine->id;         # llama.cpp
    say $engine->builder;    # cmake

=head1 DESCRIPTION

C<AI::SaveTheModels::Config::EngineSpec> is an immutable L<Moo> value object
representing a single local inference engine or Python runtime environment
declared in C<ai_config.yaml>. It supports all builder backends recognized by
L<AI::SaveTheModels::Types/BuilderKind>: C<cmake>, C<cargo>, C<make>,
C<release_binary>, C<python_venv>, C<alien>, C<system_tool>, and C<none>.

Validation of identifiers, HTTPS URLs, builder kinds, and optional SHA-256
digests is performed at construction time via L<AI::SaveTheModels::Types>.
Higher-level trust-boundary checks on build flags, Python package specs, and
environment overrides are enforced by the builder classes (and overridable via
C<--trust-config> where permitted).

=head1 ATTRIBUTES

All attributes are read-only (C<< is => 'ro' >>).

=over 4

=item C<id>

Required L<AI::SaveTheModels::Types/SafeEngineId>. Unique engine identifier
used in C<models[].engine> references and engine directory paths.

=item C<driver>

C<Str>, default C<'Generic'>. Engine driver class suffix under
C<AI::SaveTheModels::Engine::*>.

=item C<builder>

L<AI::SaveTheModels::Types/BuilderKind>, default C<'cmake'>. Build or
installation strategy for the engine.

=item C<repo>

C<Maybe[HttpsUrl]>, default C<undef>. HTTPS Git repository URL for
source-based builders.

=item C<rev>

C<Str>, default C<''>. Optional Git branch, tag, or commit revision to check
out.

=item C<recursive>

C<Bool>, default C<0>. When true, initializes Git submodules recursively.

=item C<cmake>

C<ArrayRef[Str]>, default C<[]>. Extra CMake configure flags for the C<cmake>
builder.

=item C<targets>

C<ArrayRef[Str]>, default C<[]>. Explicit build target names passed to CMake.

=item C<cargo_flags>

C<ArrayRef[Str]>, default C<[]>. Extra flags for the C<cargo> builder.

=item C<make_args>

C<ArrayRef[Str]>, default C<[]>. Extra arguments, variables, or targets for
the C<make> builder.

=item C<release_url>

C<Maybe[HttpsUrl]>, default C<undef>. HTTPS URL of a prebuilt archive or
binary for the C<release_binary> builder.

=item C<sha256>

L<AI::SaveTheModels::Types/OptionalSha256Hex>, default C<''>. Pinned 64-hex
SHA-256 digest for verifying C<release_url> downloads.

=item C<binary>

C<Maybe[Str]>, default C<undef>. Expected executable name for C<system_tool>,
C<release_binary>, or C<Generic> engines.

=item C<alien_module>

C<Maybe[Str]>, default C<undef>. C<Alien::*> module name queried by the
C<alien> builder.

=item C<launch_template>

C<ArrayRef[Str]>, default C<[]>. Argument template array for C<Generic>
engine launches.

=item C<venv_name>

L<AI::SaveTheModels::Types/SafeEngineId>, default C<'venv'>. Subdirectory name
for Python virtual environments created by C<python_venv>.

=item C<index_url>

C<Maybe[HttpsUrl]>, default C<undef>. Optional custom HTTPS PyPI index URL
for C<python_venv>.

=item C<torch_pkgs>

C<ArrayRef[Str]>, default C<[]>. PyTorch package specifiers installed first in
C<python_venv>.

=item C<extra_pkgs>

C<ArrayRef[Str]>, default C<[]>. Additional Python package specifiers
installed in C<python_venv>.

=item C<use_uv>

C<Bool>, default C<0>. When true, prefers C<uv> over C<pip> for virtual
environment package installation.

=item C<archive_source>

C<Bool>, default C<0>. When true, requests retention of fetched engine source
archives where supported.

=item C<env>

C<HashRef[Str]>, default C<{}>. Optional environment variable overrides for
building or invoking the engine (subject to sensitive-variable checks in
L<AI::SaveTheModels::Builder::Command>).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< AI::SaveTheModels::Config::EngineSpec->new( %attrs ) >>

Inherited L<Moo> constructor. Validates all provided attributes against their
type constraints and returns an immutable specification object.

=item C<< $spec->$attr >>

Read-only accessor generated by L<Moo> for each attribute listed under
L</ATTRIBUTES>.

=back

=head1 DIAGNOSTICS

Type constraint failures thrown by L<Moo>/L<Type::Tiny> during C<new()>
indicate invalid engine identifiers, non-HTTPS URLs, unknown builder kinds, or
malformed SHA-256 digests in the configuration source.

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no files or environment variables directly. Instances are
normally constructed by L<AI::SaveTheModels::Config::Loader>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Types>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

Engine specifications are shallowly immutable: attributes cannot be reassigned,
but arrayref and hashref contents returned by accessors are live references.
Callers must not mutate them in place.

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

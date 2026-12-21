package AI::SaveTheModels::Role::Builder;
# ABSTRACT: Role defining the pluggable engine/tool builder interface

use v5.36;

# VERSION

use Moo::Role;

=for architecture
Every builder under `AI::SaveTheModels::Builder::*` consumes this Moo::Role
so `AI::SaveTheModels::Engine::Registry` can dispatch build, readiness, and
archival operations polymorphically across CMake, Cargo, Make, ReleaseBinary,
PythonVenv, Alien, and SystemTool strategies without inspecting concrete class
names.

=cut

# Interface contract implemented by all engine/tool builders:
# - builder_name($self)                  : Return canonical builder identifier string
# - is_built($self, $spec, $base_dir)    : Return truthy if engine artifacts are ready
# - install($self, $spec, $base_dir, %o) : Build/install/verify engine, return result HashRef
# - archive($self, $spec, $base_dir, %o) : Archive source/artifact (or undef if inapplicable)
requires 'builder_name';
requires 'is_built';
requires 'install';
requires 'archive';

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Role::Builder - Interface role for engine build and acquisition strategies

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Role::Builder> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    package AI::SaveTheModels::Builder::Custom;
    use v5.36;
    use Moo;

    with 'AI::SaveTheModels::Role::Builder';

    sub builder_name ($self) { return 'custom'; }
    sub is_built ( $self, $spec, $base_dir ) { ... }
    sub install  ( $self, $spec, $base_dir, %opts ) { ... }
    sub archive  ( $self, $spec, $base_dir, %opts ) { return; }

=head1 DESCRIPTION

C<AI::SaveTheModels::Role::Builder> is a L<Moo::Role> defining the contract
implemented by all engine build and acquisition strategies under
C<AI::SaveTheModels::Builder::*> (CMake, Cargo, Make, ReleaseBinary,
PythonVenv, Alien, and SystemTool).

Consumers are instantiated and coordinated by
L<AI::SaveTheModels::Engine::Registry>.

=head1 SUBROUTINES/METHODS

This role declares four required methods; consuming classes must implement
each:

=over 4

=item C<< $builder->builder_name >>

Returns the canonical lowercase identifier string for the builder strategy
(for example, C<'cmake'>, C<'cargo'>, C<'make'>, C<'release_binary'>,
C<'python_venv'>, C<'alien'>, or C<'system_tool'>).

=item C<< $builder->is_built( $spec, $base_dir ) >>

Checks whether the engine described by C<$spec> is already built or available
under C<$base_dir>. Returns a boolean (C<1> or C<0>).

=item C<< $builder->install( $spec, $base_dir, %opts ) >>

Installs, compiles, downloads, or verifies the engine described by C<$spec>
under C<$base_dir>. Common options include C<resume>, C<jobs>, C<retries>,
C<capture>, C<trust_config>, C<allow_unverified>, C<archive_engines>, and
C<archive_dir>. Returns a status hashref containing at least C<ok>, C<skipped>,
and C<id>.

=item C<< $builder->archive( $spec, $base_dir, %opts ) >>

Archives the engine source or release artifact into C<archive_dir> (if
supported by the strategy), returning metadata or C<undef> when archival does
not apply.

=back

=head1 DIAGNOSTICS

Composing this role into a class that omits any required method causes a
compile-time L<Moo::Role> exception naming the missing method(s).

=head1 CONFIGURATION AND ENVIRONMENT

This role reads no configuration files or environment variables directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo::Role>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

None known. Method signatures and return hash keys are enforced by convention
and tests rather than runtime type wrappers inside the role itself.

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

package AI::SaveTheModels::Engine::Registry;
# ABSTRACT: Factory and coordinator for pluggable engine drivers and builders

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(HashRef Maybe);

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Cargo;
use AI::SaveTheModels::Builder::CMake;
use AI::SaveTheModels::Builder::Make;
use AI::SaveTheModels::Builder::PythonVenv;
use AI::SaveTheModels::Builder::ReleaseBinary;
use AI::SaveTheModels::Builder::SystemTool;
use AI::SaveTheModels::Engine::Generic;
use AI::SaveTheModels::Engine::LlamaCpp;
use AI::SaveTheModels::Engine::PythonVenv;
use AI::SaveTheModels::Engine::StableDiffusionCpp;
use AI::SaveTheModels::Engine::Strata;
use AI::SaveTheModels::Engine::WhisperCpp;

=for architecture
Centralizing builder and engine driver instantiation inside this registry
memoizes stateless adapters per registry instance (`_builders`, `_engines`)
and forwards an optional shared `downloader` into `Builder::ReleaseBinary`
without forcing callers to couple directly to concrete `Builder::*` or
`Engine::*` packages.

=cut

has downloader => (
    is      => 'ro',
    isa     => Maybe [ sub { ref( $_[0] ) } ],
    default => sub {undef},
);

has _builders => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

has _engines => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

#-----------------------------------------------------------------------------
# Purpose : Return a cached builder instance matching `$kind`, instantiating
#           it on first use.
# Args    : $self - AI::SaveTheModels::Engine::Registry instance.
#           $kind - Case-insensitive builder key (defaults to `'cmake'`).
# Returns : Object consuming `AI::SaveTheModels::Role::Builder`.
# Throws  : Dies if `$kind` is not one of the registered builder strategies.
#-----------------------------------------------------------------------------
sub get_builder ( $self, $kind ) {
    my $key = lc( $kind // 'cmake' );
    return $self->_builders->{$key} if exists $self->_builders->{$key};

    my $b;
    if ( $key eq 'cmake' ) {
        $b = AI::SaveTheModels::Builder::CMake->new;
    }
    elsif ( $key eq 'cargo' ) {
        $b = AI::SaveTheModels::Builder::Cargo->new;
    }
    elsif ( $key eq 'make' ) {
        $b = AI::SaveTheModels::Builder::Make->new;
    }
    elsif ( $key eq 'release_binary' ) {
        $b = AI::SaveTheModels::Builder::ReleaseBinary->new(
            ( defined $self->downloader ? ( downloader => $self->downloader ) : () ), );
    }
    elsif ( $key eq 'python_venv' ) {
        $b = AI::SaveTheModels::Builder::PythonVenv->new;
    }
    elsif ( $key eq 'alien' ) {
        $b = AI::SaveTheModels::Builder::Alien->new;
    }
    elsif ( $key eq 'system_tool' ) {
        $b = AI::SaveTheModels::Builder::SystemTool->new;
    }
    else {
        die "ERROR: Unknown engine builder '$kind'.\n";
    }

    $self->_builders->{$key} = $b;
    return $b;
}

#-----------------------------------------------------------------------------
# Purpose : Return a cached inference engine driver instance matching
#           `$driver_name`, instantiating it on first use.
# Args    : $self        - AI::SaveTheModels::Engine::Registry instance.
#           $driver_name - Driver name (defaults to `'Generic'`).
# Returns : Object consuming `AI::SaveTheModels::Role::Engine`.
# Throws  : Dies if `$driver_name` is not one of the registered drivers.
#-----------------------------------------------------------------------------
sub get_engine ( $self, $driver_name ) {
    my $key = $driver_name // 'Generic';
    return $self->_engines->{$key} if exists $self->_engines->{$key};

    my %map = (
        LlamaCpp           => 'AI::SaveTheModels::Engine::LlamaCpp',
        WhisperCpp         => 'AI::SaveTheModels::Engine::WhisperCpp',
        StableDiffusionCpp => 'AI::SaveTheModels::Engine::StableDiffusionCpp',
        Strata             => 'AI::SaveTheModels::Engine::Strata',
        PythonVenv         => 'AI::SaveTheModels::Engine::PythonVenv',
        Generic            => 'AI::SaveTheModels::Engine::Generic',
    );
    my $cls = $map{$key}
      or die "ERROR: Unknown engine driver '$key'.\n";

    my $drv = $cls->new;
    $self->_engines->{$key} = $drv;
    return $drv;
}

#-----------------------------------------------------------------------------
# Purpose : Install/build an engine using its configured builder strategy,
#           skipping cleanly when `builder` is `'none'`.
# Args    : $self     - AI::SaveTheModels::Engine::Registry instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
#           %opts     - Forwarded builder options.
# Returns : Builder result HashRef (or `{ ok => 1, skipped => 1, id => ... }`).
# Throws  : Propagates errors from `get_builder` or `$builder->install`.
#-----------------------------------------------------------------------------
sub install_engine ( $self, $spec, $base_dir, %opts ) {
    return { ok => 1, skipped => 1, id => $spec->id }
      if $spec->builder eq 'none';
    my $builder = $self->get_builder( $spec->builder );
    return $builder->install( $spec, $base_dir, %opts );
}

#-----------------------------------------------------------------------------
# Purpose : Determine whether an engine is built according to its builder or
#           already runnable according to its engine driver.
# Args    : $self     - AI::SaveTheModels::Engine::Registry instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if ready, 0 otherwise).
# Throws  : Propagates errors from `get_builder` or `get_engine`.
#-----------------------------------------------------------------------------
sub is_engine_ready ( $self, $spec, $base_dir ) {
    if ( $spec->builder ne 'none' ) {
        my $b = $self->get_builder( $spec->builder );
        return 1 if $b->is_built( $spec, $base_dir );
    }
    my $drv = $self->get_engine( $spec->driver );
    return $drv->is_installed( $spec, $base_dir );
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Engine::Registry - Factory for inference engine drivers and builders

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Engine::Registry>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Engine::Registry;

    my $registry = AI::SaveTheModels::Engine::Registry->new(
        downloader => $downloader,
    );

    if ( !$registry->is_engine_ready( $engine_spec, $engines_dir ) ) {
        $registry->install_engine( $engine_spec, $engines_dir, resume => 1 );
    }
    my $driver = $registry->get_engine( $engine_spec->driver );

=head1 DESCRIPTION

C<AI::SaveTheModels::Engine::Registry> maps engine specifications to their
corresponding C<Builder::*> and C<Engine::*> implementations and caches
instances per registry object.

Supported builder strategies: C<cmake>, C<cargo>, C<make>, C<release_binary>,
C<python_venv>, C<alien>, and C<system_tool> (plus C<none> handled in
C<install_engine> and C<is_engine_ready>).

Supported engine drivers: C<LlamaCpp>, C<WhisperCpp>, C<StableDiffusionCpp>,
C<Strata>, C<PythonVenv>, and C<Generic>.

=head1 ATTRIBUTES

=over 4

=item C<downloader>

Optional read-only downloader object reference forwarded into
L<AI::SaveTheModels::Builder::ReleaseBinary> when instantiated. Defaults to
C<undef> (letting C<ReleaseBinary> construct its own default transport).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $registry->get_builder( $kind ) >>

Returns a cached builder for C<$kind> (case-insensitive, defaulting to
C<'cmake'>). Dies on unknown builder names.

=item C<< $registry->get_engine( $driver_name ) >>

Returns a cached engine driver for C<$driver_name> (case-sensitive, defaulting
to C<'Generic'>). Dies on unknown driver names.

=item C<< $registry->install_engine( $spec, $base_dir, %opts ) >>

Returns C<< { ok => 1, skipped => 1, id => $spec->id } >> when
C<< $spec->builder eq 'none' >>; otherwise delegates to
C<< $self->get_builder($spec->builder)->install( $spec, $base_dir, %opts ) >>.

=item C<< $registry->is_engine_ready( $spec, $base_dir ) >>

Returns C<1> if the builder (when not C<'none'>) reports C<is_built>, or if
the engine driver reports C<is_installed>; otherwise C<0>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Unknown engine builder 'E<lt>kindE<gt>'.>

Thrown by C<get_builder> when C<$kind> is not a recognized builder key.

=item C<ERROR: Unknown engine driver 'E<lt>keyE<gt>'.>

Thrown by C<get_engine> when C<$driver_name> is not a recognized driver name.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads no configuration files or environment variables directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=item *

Distribution modules: all C<AI::SaveTheModels::Builder::*> and
C<AI::SaveTheModels::Engine::*> classes listed in L</DESCRIPTION>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

Driver names passed to C<get_engine> are matched case-sensitively, whereas
builder names passed to C<get_builder> are lowercased.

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

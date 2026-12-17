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

has downloader => (
    is      => 'ro',
    isa     => Maybe [ sub { ref($_[0]) } ],
    default => sub { undef },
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
            ( defined $self->downloader ? ( downloader => $self->downloader ) : () ),
        );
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

sub install_engine ( $self, $spec, $base_dir, %opts ) {
    return { ok => 1, skipped => 1, id => $spec->id }
      if $spec->builder eq 'none';
    my $builder = $self->get_builder( $spec->builder );
    return $builder->install( $spec, $base_dir, %opts );
}

sub is_engine_ready ( $self, $spec, $base_dir ) {
    if ( $spec->builder ne 'none' ) {
        my $b = $self->get_builder( $spec->builder );
        return 1 if $b->is_built( $spec, $base_dir );
    }
    my $drv = $self->get_engine( $spec->driver );
    return $drv->is_installed( $spec, $base_dir );
}

=head1 NAME

AI::SaveTheModels::Engine::Registry - Factory for inference engine drivers and builders

=head1 DESCRIPTION

Maps engine specifications to their corresponding C<Builder::*> and C<Engine::*>
implementations, supporting C<cmake>, C<cargo>, C<make>, C<release_binary>,
C<python_venv>, C<alien>, and C<system_tool> strategies.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

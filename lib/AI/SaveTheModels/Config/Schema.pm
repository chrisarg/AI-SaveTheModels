package AI::SaveTheModels::Config::Schema;
# ABSTRACT: Root configuration object for AI::SaveTheModels

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(ArrayRef HashRef InstanceOf Int Str);

has schema_version => (
    is      => 'ro',
    isa     => Int,
    default => sub { 2 },
);

has source_file => (
    is      => 'ro',
    isa     => Str,
    default => sub { '' },
);

has defaults => (
    is      => 'ro',
    isa     => HashRef,
    default => sub {
        {
            quant_regex     => '(?i)\\.gguf$',
            exclude_regex   => '',
            archive_engines => 0,
            verify_sources  => ['huggingface'],
        };
    },
);

has sources => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

has engines => (
    is      => 'ro',
    isa     => ArrayRef [ InstanceOf ['AI::SaveTheModels::Config::EngineSpec'] ],
    default => sub { [] },
);

has models => (
    is      => 'ro',
    isa     => ArrayRef [ InstanceOf ['AI::SaveTheModels::Config::ModelSpec'] ],
    default => sub { [] },
);

sub engine_by_id ( $self, $id ) {
    return unless defined $id;
    for my $e ( @{ $self->engines } ) {
        return $e if $e->id eq $id;
    }
    return;
}

sub model_by_id ( $self, $id ) {
    return unless defined $id;
    for my $m ( @{ $self->models } ) {
        return $m if $m->id eq $id;
    }
    return;
}

sub select_models ( $self, %opts ) {
    my @model_ids = grep { defined && length } @{ $opts{models} // [] };
    if (@model_ids) {
        my %want = map { $_ => 1 } @model_ids;
        return [ grep { $want{ $_->id } } @{ $self->models } ];
    }

    my @tiers = grep { defined && length } @{ $opts{tiers} // ['all'] };
    my %want_tier = map { $_ => 1 } @tiers;
    return [ @{ $self->models } ] if $want_tier{all} || !@tiers;
    return [ grep { $want_tier{ $_->tier } } @{ $self->models } ];
}

sub known_repos ($self) {
    my %known;
    for my $m ( @{ $self->models } ) {
        $known{ lc( $m->repo ) } = $m if defined $m->repo && length $m->repo;
        for my $attr (qw(model_url vae_url clip_l_url t5xxl_url)) {
            my $u = $m->$attr;
            if ( defined $u && $u =~ m{huggingface\.co/([^/]+/[^/?#]+)}i ) {
                $known{ lc($1) } = $m;
            }
        }
    }
    return \%known;
}

sub known_model_ids ($self) {
    return { map { $_->id => 1 } @{ $self->models } };
}

sub native_engines ($self) {
    return [ grep { $_->builder ne 'python_venv' } @{ $self->engines } ];
}

sub python_engines ($self) {
    return [ grep { $_->builder eq 'python_venv' } @{ $self->engines } ];
}

=head1 NAME

AI::SaveTheModels::Config::Schema - Normalized root configuration model

=head1 DESCRIPTION

Holds validated C<defaults>, C<sources>, C<engines>, and C<models> objects
loaded from either v1 or v2 C<ai_config.yaml> files, with helper selectors for
tiers, model IDs, engines, and deduplication indexes.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

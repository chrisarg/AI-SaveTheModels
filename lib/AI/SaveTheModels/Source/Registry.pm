package AI::SaveTheModels::Source::Registry;
# ABSTRACT: Source driver factory and multi-source SHA256 cross-verifier

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(HashRef InstanceOf);

use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Source::DirectURL;
use AI::SaveTheModels::Source::HuggingFace;
use AI::SaveTheModels::Source::TheAIDB;
use AI::SaveTheModels::Source::Whisper;

has http => (
    is      => 'ro',
    isa     => InstanceOf ['AI::SaveTheModels::HTTP'],
    default => sub { AI::SaveTheModels::HTTP->new },
);

has sources_config => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

has _instances => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

sub get ( $self, $name ) {
    my $key = lc( $name // 'huggingface' );
    $key = 'huggingface' if $key eq 'hf';
    return $self->_instances->{$key} if exists $self->_instances->{$key};

    my $cfg = $self->sources_config->{$key} // {};
    my $drv;
    if ( $key eq 'huggingface' ) {
        $drv = AI::SaveTheModels::Source::HuggingFace->new(
            http => $self->http,
            ( defined $cfg->{base_url} ? ( base_url => $cfg->{base_url} ) : () ),
        );
    }
    elsif ( $key eq 'theaidb' ) {
        $drv = AI::SaveTheModels::Source::TheAIDB->new(
            http => $self->http,
            ( defined $cfg->{base_url}   ? ( base_url   => $cfg->{base_url} )   : () ),
            ( defined $cfg->{public_key} ? ( public_key => $cfg->{public_key} ) : () ),
            ( defined $cfg->{cache_dir}  ? ( cache_dir  => $cfg->{cache_dir} )  : () ),
        );
    }
    elsif ( $key eq 'whisper' ) {
        $drv = AI::SaveTheModels::Source::Whisper->new(
            huggingface => $self->get('huggingface'),
        );
    }
    elsif ( $key eq 'direct_url' ) {
        $drv = AI::SaveTheModels::Source::DirectURL->new(
            http        => $self->http,
            huggingface => $self->get('huggingface'),
        );
    }
    else {
        die "ERROR: Unknown model source '$name'.\n";
    }

    $self->_instances->{$key} = $drv;
    return $drv;
}

sub resolve_model ( $self, $model_spec, %opts ) {
    my $src = $self->get( $model_spec->source );
    return $src->resolve_files( $model_spec, %opts );
}

sub cross_verify_hash ( $self, $repo, $rel_path, $actual_sha256, $source_names = ['huggingface'] ) {
    my %results;
    my $any_match    = 0;
    my $any_mismatch = 0;

    for my $sname (@$source_names) {
        my $src = $self->get($sname);
        my $res = $src->verify_hash( $repo, $rel_path, $actual_sha256 );
        $results{ $src->source_name } = $res;
        $any_match    = 1 if $res->{status} eq 'MATCH';
        $any_mismatch = 1 if $res->{status} eq 'MISMATCH';
    }

    my $overall =
        $any_mismatch ? 'MISMATCH'
      : $any_match    ? 'MATCH'
      :                 'UNAVAILABLE';

    return {
        status  => $overall,
        sources => \%results,
    };
}

=head1 NAME

AI::SaveTheModels::Source::Registry - Factory for pluggable model sources

=head1 DESCRIPTION

Instantiates and caches L<AI::SaveTheModels::Role::Source> drivers
(C<huggingface>, C<theaidb>, C<direct_url>, C<whisper>) sharing a single
L<AI::SaveTheModels::HTTP> client, and coordinates multi-source SHA256
cross-verification.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

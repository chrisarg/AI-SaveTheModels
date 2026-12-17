package AI::SaveTheModels::Transfer::QueueItem;
# ABSTRACT: Single file transfer job specification

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(Maybe Str);
use AI::SaveTheModels::Types qw(HttpsUrl NonNegInt OptionalSha256Hex SafeId);

has model_id => (
    is       => 'ro',
    isa      => SafeId,
    required => 1,
);

has url => (
    is       => 'ro',
    isa      => HttpsUrl,
    required => 1,
);

has dest => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has size => (
    is      => 'ro',
    isa     => Maybe [NonNegInt],
    default => sub { undef },
);

has sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub { '' },
    coerce  => sub { lc( $_[0] // '' ) },
);

has source => (
    is      => 'ro',
    isa     => Str,
    default => sub { 'huggingface' },
);

has repo => (
    is      => 'ro',
    isa     => Str,
    default => sub { '' },
);

has rel_path => (
    is      => 'ro',
    isa     => Str,
    default => sub { '' },
);

sub part_path ($self) {
    return $self->dest . '.part';
}

=head1 NAME

AI::SaveTheModels::Transfer::QueueItem - Single download transfer job object

=head1 DESCRIPTION

Immutable L<Moo> value object representing one remote artifact queued for
resumable download, cryptographic verification, and atomic promotion.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

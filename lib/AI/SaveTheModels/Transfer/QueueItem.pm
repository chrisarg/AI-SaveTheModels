package AI::SaveTheModels::Transfer::QueueItem;
# ABSTRACT: Single file transfer job specification

use v5.36;

# VERSION

use Moo;
use Types::Standard          qw(Maybe Str);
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
    default => sub {undef},
);

has sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub {''},
    coerce  => sub { lc( $_[0] // '' ) },
);

has source => (
    is      => 'ro',
    isa     => Str,
    default => sub {'huggingface'},
);

has repo => (
    is      => 'ro',
    isa     => Str,
    default => sub {''},
);

has rel_path => (
    is      => 'ro',
    isa     => Str,
    default => sub {''},
);

=for data
Immutable value object enforcing boundary type constraints (`SafeId`,
`HttpsUrl`, `Maybe[NonNegInt]`, `OptionalSha256Hex`) before a job enters
`Transfer::Pool` or `Transfer::Worker`. `sha256` is coerced to lowercase at
construction so downstream digest comparisons stay case-normalized.

=cut

# Return the conventional `.part` staging path adjacent to `dest`.
sub part_path ($self) {
    return $self->dest . '.part';
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Transfer::QueueItem - Single download transfer job object

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Transfer::QueueItem>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Transfer::QueueItem;

    my $item = AI::SaveTheModels::Transfer::QueueItem->new(
        model_id => 'tiny-llm',
        url      => 'https://huggingface.co/org/repo/resolve/main/model.gguf',
        dest     => '/var/lib/models/tiny-llm/model.gguf',
        size     => 1048576,
        sha256   => 'a' x 64,
        source   => 'huggingface',
        repo     => 'org/repo',
        rel_path => 'model.gguf',
    );

    my $part = $item->part_path;    # '/var/lib/models/tiny-llm/model.gguf.part'

=head1 DESCRIPTION

C<AI::SaveTheModels::Transfer::QueueItem> is an immutable L<Moo> value object
representing one remote model artifact queued for resumable download,
cryptographic verification, and atomic promotion by
L<AI::SaveTheModels::Transfer::Pool> and
L<AI::SaveTheModels::Transfer::Worker>.

=head1 ATTRIBUTES

=over 4

=item C<model_id>

Required read-only model identifier validated by C<SafeId>.

=item C<url>

Required read-only download URL validated by C<HttpsUrl>.

=item C<dest>

Required read-only final filesystem destination path.

=item C<size>

Optional expected byte length validated by C<Maybe[NonNegInt]>. Defaults to
C<undef>.

=item C<sha256>

Optional expected 64-hex SHA256 digest validated by C<OptionalSha256Hex> and
coerced to lowercase. Defaults to C<''>.

=item C<source>

Upstream source identifier string. Defaults to C<'huggingface'>.

=item C<repo>

Upstream repository slug or identifier. Defaults to C<''>.

=item C<rel_path>

Relative path within the model directory/repository. Defaults to C<''>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $item->part_path >>

Returns the staging file path C<< $item->dest . '.part' >>.

=back

=head1 DIAGNOSTICS

Type constraint failures from L<AI::SaveTheModels::Types> or
L<Types::Standard> are thrown at construction time if C<model_id>, C<url>,
C<size>, or C<sha256> violate their declared constraints.

=head1 CONFIGURATION AND ENVIRONMENT

None.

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

C<dest> is validated only as C<Str>; callers are responsible for deriving safe
local paths (for example via L<AI::SaveTheModels::Security/rel_to_local>)
before constructing a queue item.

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

package AI::SaveTheModels::Role::Source;
# ABSTRACT: Role defining the pluggable model source/registry interface

use v5.36;

# VERSION

use Moo::Role;

=for architecture
Model registry integrations under `AI::SaveTheModels::Source::*` consume this
Moo::Role so pulling, discovery, and hash verification flows remain uniform
across HuggingFace Hub, TheAIDB signed exports, DirectURL specs, and Whisper
GGML releases.

=cut

# Interface contract implemented by all model source/registry adapters:
# - source_name($self)              : Return canonical source identifier string
# - resolve_files($self, $spec, %o) : Return list/arrayref of downloadable file descriptors
# - discover($self, %opts)          : Discover available models matching caller criteria
# - verify_hash($self, ...)         : Verify local file integrity against source metadata
requires 'source_name';
requires 'resolve_files';
requires 'discover';
requires 'verify_hash';

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Role::Source - Interface role for pluggable model registries

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Role::Source> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    package AI::SaveTheModels::Source::Custom;
    use v5.36;
    use Moo;

    with 'AI::SaveTheModels::Role::Source';

    sub source_name   ($self) { return 'custom'; }
    sub resolve_files ( $self, $spec, %opts ) { ... }
    sub discover      ( $self, %opts ) { ... }
    sub verify_hash   ( $self, $path, $expected, %opts ) { ... }

=head1 DESCRIPTION

C<AI::SaveTheModels::Role::Source> is a L<Moo::Role> defining the pluggable
model registry contract implemented by
L<AI::SaveTheModels::Source::HuggingFace>,
L<AI::SaveTheModels::Source::TheAIDB>,
L<AI::SaveTheModels::Source::DirectURL>, and
L<AI::SaveTheModels::Source::Whisper>.

=head1 SUBROUTINES/METHODS

Consuming classes must implement these four required methods:

=over 4

=item C<< $source->source_name >>

Returns the canonical identifier string for the model source.

=item C<< $source->resolve_files( $spec, %opts ) >>

Resolves a model specification into concrete HTTPS download entries (URLs,
local relative paths, sizes, and optional expected digests).

=item C<< $source->discover( %opts ) >>

Searches or enumerates models available from the registry according to C<%opts>.

=item C<< $source->verify_hash( ... ) >>

Verifies downloaded artifact digests against registry-provided checksums or
signatures.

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

None known.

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

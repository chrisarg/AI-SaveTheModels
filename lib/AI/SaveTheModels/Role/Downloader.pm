package AI::SaveTheModels::Role::Downloader;
# ABSTRACT: Role defining the pluggable file download transport interface

use v5.36;

# VERSION

use Moo::Role;

=for architecture
Separating transport mechanics behind this Moo::Role lets transfer workers
and `Builder::ReleaseBinary` operate identically against the default `curl`
binary transport and the pure-Perl `HTTP::Tiny` streaming fallback, including
Range-resume negotiation and HTTP 416 reset handling.

=cut

# Interface contract implemented by all file download transports:
# - name($self)                             : Return transport identifier string
# - supports_resume($self)                  : Return truthy if HTTP Range resume is supported
# - check_available($self)                  : Return truthy if transport prerequisites are met
# - download_file($self, $url, $part, %opt) : Stream $url into $part, return result HashRef
requires 'name';
requires 'supports_resume';
requires 'check_available';
requires 'download_file';

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Role::Downloader - Interface role for weight download transports

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Role::Downloader>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    package AI::SaveTheModels::Downloader::Custom;
    use v5.36;
    use Moo;

    with 'AI::SaveTheModels::Role::Downloader';

    sub name            ($self) { return 'custom'; }
    sub supports_resume ($self) { return 1; }
    sub check_available ($self) { return 1; }
    sub download_file   ( $self, $url, $part_path, %opts ) { ... }

=head1 DESCRIPTION

C<AI::SaveTheModels::Role::Downloader> is a L<Moo::Role> defining the
transport contract used for streaming HTTPS model weights and release binary
artifacts into C<.part> staging files.

Implemented by L<AI::SaveTheModels::Downloader::Curl> (default resumable
multi-GB transport) and L<AI::SaveTheModels::Downloader::HTTPTiny> (pure-Perl
streaming fallback).

=head1 SUBROUTINES/METHODS

Consuming classes must implement these four required methods:

=over 4

=item C<< $dl->name >>

Returns the canonical identifier string for the downloader backend (for
example, C<'curl'> or C<'http_tiny'>).

=item C<< $dl->supports_resume >>

Returns a boolean indicating whether the backend supports HTTP C<Range>
resumption on pre-existing C<.part> files.

=item C<< $dl->check_available >>

Returns a boolean indicating whether the backend can be used in the current
environment (for example, whether an external binary is present).

=item C<< $dl->download_file( $url, $part_path, %opts ) >>

Downloads C<$url> into C<$part_path> (typically honoring C<resume> and
optional progress callbacks) and returns a status hashref containing C<ok>,
C<http_code> (when available), C<exit_code>, C<reset_range>, and C<error>.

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

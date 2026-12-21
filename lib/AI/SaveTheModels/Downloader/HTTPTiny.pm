package AI::SaveTheModels::Downloader::HTTPTiny;
# ABSTRACT: Pure-Perl HTTP::Tiny streaming Range-resume fallback downloader

use v5.36;

# VERSION

use Moo;
use File::Basename  qw(dirname);
use File::Path      qw(make_path);
use Types::Standard qw(InstanceOf);

use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Security qw(
  assert_https_url
  assert_not_symlink
  file_size_nosymlink
  sanitize_print
  sysopen_nosymlink_wo
);

with 'AI::SaveTheModels::Role::Downloader';

has http => (
    is      => 'ro',
    isa     => InstanceOf ['AI::SaveTheModels::HTTP'],
    default => sub { AI::SaveTheModels::HTTP->new( timeout => 120, retries => 1 ) },
);

=for protocol
Streaming HTTP Range resumption state machine: when a non-empty `.part` staging
file exists and resumption is enabled, the request includes `Range: bytes=N-`.
Inside `data_callback`, the target descriptor is opened lazily with `O_NOFOLLOW`
only after confirming HTTP `206 Partial Content` (append mode, keeping the prior
byte count) or `200 OK` (truncate/restart from byte 0 when the origin ignores
`Range`), ensuring non-success responses never clobber an existing partial file.
A zero-byte `200`/`206` response where `data_callback` is never invoked falls
back to an explicit `O_NOFOLLOW` open/write after the request completes. HTTP
`416 Range Not Satisfiable` returns `reset_range => 1` with `exit_code => 33`
(matching curl's range-error exit code) so the caller can truncate and retry
cleanly from byte 0.

=cut

# Role::Downloader capability accessors (always available pure-Perl fallback).
sub name            ($self) { return 'http_tiny'; }
sub supports_resume ($self) { return 1; }
sub check_available ($self) { return 1; }

#-----------------------------------------------------------------------------
# Purpose : Stream an HTTPS resource to a `.part` staging file with optional
#           HTTP Range resumption and incremental chunk progress callbacks.
# Args    : $self      - AI::SaveTheModels::Downloader::HTTPTiny instance.
#           $url       - HTTPS URL to download (validated by assert_https_url).
#           $part_path - Destination `.part` staging file path (must not be a
#                        symlink).
#           %opts      - Optional named arguments:
#                        resume   => Bool (default 1; send Range if part > 0)
#                        on_chunk => CodeRef invoked with cumulative byte count
# Returns : HashRef status record with keys:
#           ok          => 1 on HTTP 200/206 success, 0 on failure
#           http_code   => Numeric HTTP status (omitted on zero-byte open error)
#           exit_code   => 0 on success, 33 on HTTP 416 (curl parity), 1 else
#           reset_range => 1 on HTTP 416 signaling caller to restart at byte 0
#           error       => Empty string on success, sanitized diagnostic on fail
# Throws  : Dies on non-HTTPS URL, symlink staging path, directory creation
#           failure, or write errors on the `.part` filehandle.
#-----------------------------------------------------------------------------
sub download_file ( $self, $url, $part_path, %opts ) {
    # Phase 1: Preflight URL/symlink validation and parent directory creation.
    assert_https_url($url);
    assert_not_symlink($part_path);

    my $dir = dirname($part_path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;

    # Phase 2: Negotiate HTTP Range resumption from any existing `.part` size.
    my $resume   = exists $opts{resume} ? $opts{resume} : 1;
    my $existing = file_size_nosymlink($part_path) // 0;
    my %headers;
    my $want_resume = ( $resume && $existing > 0 ) ? 1 : 0;
    $headers{Range} = "bytes=$existing-" if $want_resume;

    my $fh;
    my $bytes_written = $want_resume ? $existing : 0;
    my $on_chunk      = $opts{on_chunk};

    # Phase 3: Stream response chunks via data_callback with lazy O_NOFOLLOW open.
    # DEFENSIVE: Open `$fh` lazily inside `data_callback` only after confirming
    # HTTP 200 or 206 so 416/4xx/5xx error responses never truncate or corrupt
    # an existing `.part` file needed for retry/recovery.
    my $res = $self->http->get(
        $url,
        retries       => 1,
        headers       => \%headers,
        data_callback => sub ( $chunk, $response ) {
            my $status = $response->{status} // 0;
            return unless $status == 200 || $status == 206;
            if ( !$fh ) {
                my $do_append = ( $status == 206 && $want_resume ) ? 1 : 0;
                $bytes_written = 0 unless $do_append;
                # Security invariant (SEC-11): Open .part staging file atomically with O_NOFOLLOW.
                $fh = sysopen_nosymlink_wo( $part_path, append => $do_append );
            }
            print {$fh} $chunk
              or die "ERROR: Write error on '$part_path': $!\n";
            $bytes_written += length($chunk);
            $on_chunk->($bytes_written) if $on_chunk;
        },
    );

    close $fh if $fh;

    my $status = $res->{status} // 0;

    # Phase 4: Handle zero-byte valid responses where data_callback was never invoked.
    if ( ( $status == 200 || $status == 206 ) && !$fh ) {
        my $content   = $res->{content} // '';
        my $do_append = ( $status == 206 && $want_resume ) ? 1 : 0;
        my $zfh       = eval { sysopen_nosymlink_wo( $part_path, append => $do_append ) };
        if ( my $err = $@ ) {
            chomp $err;
            return { ok => 0, exit_code => 1, reset_range => 0, error => sanitize_print($err) };
        }
        print {$zfh} $content;
        close $zfh;
        return { ok => 1, http_code => $status, exit_code => 0, reset_range => 0, error => '' };
    }

    # Phase 5: Classify final HTTP status into caller-consumable result hash.
    if ( $status == 200 || $status == 206 ) {
        return { ok => 1, http_code => $status, exit_code => 0, reset_range => 0, error => '' };
    }

    if ( $status == 416 ) {
        return {
            ok          => 0,
            http_code   => 416,
            exit_code   => 33,    # Match curl's CURLE_RANGE_ERROR exit code
            reset_range => 1,
            error       => 'HTTP 416 Range Not Satisfiable',
        };
    }

    # Security invariant (SEC-09): Surface HTTP::Tiny 599 TLS/callback diagnostic details.
    my $detail
      = ( $status == 599 && defined( $res->{content} ) && length( $res->{content} ) )
      ? ': ' . sanitize_print( $res->{content} )
      : '';
    return {
        ok          => 0,
        http_code   => $status,
        exit_code   => 1,
        reset_range => 0,
        error       => "HTTP $status (" . sanitize_print( $res->{reason} // 'error' ) . ")$detail",
    };
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Downloader::HTTPTiny - Pure-Perl HTTP::Tiny streaming Range-resume fallback downloader

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Downloader::HTTPTiny>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Downloader::HTTPTiny;

    my $dl = AI::SaveTheModels::Downloader::HTTPTiny->new;

    my $result = $dl->download_file(
        'https://huggingface.co/org/repo/resolve/main/model.gguf',
        '/var/lib/models/model.gguf.part',
        resume   => 1,
        on_chunk => sub ($total_bytes) {
            # Update progress indicator with cumulative bytes written
        },
    );

    if ( !$result->{ok} ) {
        if ( $result->{reset_range} ) {
            # Server returned HTTP 416; truncate .part and retry from byte 0
        }
        die "Download failed: $result->{error}\n";
    }

=head1 DESCRIPTION

C<AI::SaveTheModels::Downloader::HTTPTiny> is the zero-external-binary
streaming download transport implementing L<AI::SaveTheModels::Role::Downloader>
on top of L<AI::SaveTheModels::HTTP>. It serves as the automatic fallback when
C<curl> is unavailable or disabled.

Downloads are streamed directly to a C<.part> staging file via
C<HTTP::Tiny>'s C<data_callback> so multi-gigabyte model weights are never
buffered in memory. When an existing C<.part> file is present and C<resume> is
enabled, the downloader issues an HTTP C<Range: bytes=N-> request and handles
three server outcomes cleanly:

=over 4

=item *

B<HTTP 206 Partial Content> — Opens the existing C<.part> file in append mode
with C<O_NOFOLLOW> and continues streaming from byte C<N>.

=item *

B<HTTP 200 OK> — Server ignored C<Range> or returned a full representation;
opens the C<.part> file with truncation and restarts from byte 0.

=item *

B<HTTP 416 Range Not Satisfiable> — Leaves the existing C<.part> file
untouched and returns C<< reset_range => 1 >> with C<< exit_code => 33 >>
(matching C<curl>'s range-error convention) so L<AI::SaveTheModels::Transfer::Worker>
can reset the partial file and retry.

=back

=head1 ATTRIBUTES

=over 4

=item C<http>

Read-only L<AI::SaveTheModels::HTTP> client instance used to execute streaming
requests. Defaults to C<< AI::SaveTheModels::HTTP->new( timeout => 120, retries => 1 ) >>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $dl->name >>

Returns the transport identifier string C<'http_tiny'>.

=item C<< $dl->supports_resume >>

Returns C<1>, advertising HTTP C<Range> resumption support.

=item C<< $dl->check_available >>

Returns C<1>; this pure-Perl transport has no external binary prerequisites.

=item C<< $dl->download_file( $url, $part_path, %opts ) >>

Streams C<$url> into C<$part_path>, creating parent directories if needed.
Accepts optional named parameters:

=over 4

=item C<resume>

Boolean (default C<1>). When true and C<$part_path> already has a non-zero
size, sends an HTTP C<Range> header to resume from the current byte offset.

=item C<on_chunk>

Optional coderef invoked after each written chunk with the cumulative byte
count written to C<$part_path>.

=back

Returns a hashref with keys C<ok>, C<http_code> (when an HTTP response was
obtained), C<exit_code>, C<reset_range>, and C<error>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing non-HTTPS ...>

Thrown by L<AI::SaveTheModels::Security/assert_https_url> when C<$url> does
not use the C<https://> scheme.

=item C<ERROR: Refusing symlink ...>

Thrown by L<AI::SaveTheModels::Security/assert_not_symlink> or
L<AI::SaveTheModels::Security/sysopen_nosymlink_wo> when C<$part_path> is a
symbolic link (or swapped to a symlink before atomic C<O_NOFOLLOW> open).

=item C<ERROR: Write error on 'E<lt>part_pathE<gt>': E<lt>errnoE<gt>>

Thrown inside C<data_callback> if writing a streamed chunk to the C<.part>
filehandle fails (for example, disk full or I/O error).

=item C<HTTP 416 Range Not Satisfiable>

Returned in C<< $result->{error} >> together with C<< ok => 0 >>,
C<< http_code => 416 >>, C<< exit_code => 33 >>, and C<< reset_range => 1 >>
when the existing C<.part> offset is no longer satisfiable by the origin
server.

=item C<HTTP 599 (E<lt>reasonE<gt>): E<lt>diagnosticE<gt>>

Returned in C<< $result->{error} >> when C<HTTP::Tiny> reports an internal
client error (such as TLS certificate verification failure, socket timeout, or
callback exception), surfacing the sanitized diagnostic body from
C<< $res->{content} >>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Proxy, TLS verification,
and C<HF_TOKEN> scoping for Hugging Face endpoints are governed by the
underlying L<AI::SaveTheModels::HTTP> instance passed to C<http>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Basename>, L<File::Path>.

=item *

CPAN modules: L<Moo>, L<Types::Standard>, L<IO::Socket::SSL> (via
L<AI::SaveTheModels::HTTP>).

=item *

Distribution modules: L<AI::SaveTheModels::HTTP>,
L<AI::SaveTheModels::Role::Downloader>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. On platforms where C<O_NOFOLLOW> is not supported by the
operating system (such as native Win32), symlink refusal falls back to the
C<lstat> checks enforced by L<AI::SaveTheModels::Security>.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

Single-connection pure-Perl streaming is typically slower than C<curl> on
high-bandwidth links and does not support HTTP/2 multiplexing.

=item *

Retry attempts are delegated to L<AI::SaveTheModels::Transfer::Worker> rather
than performed internally (C<retries =E<gt> 1> is passed to
L<AI::SaveTheModels::HTTP/get>).

=back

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

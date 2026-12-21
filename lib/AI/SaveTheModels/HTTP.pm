package AI::SaveTheModels::HTTP;
# ABSTRACT: HTTPS-only HTTP::Tiny + IO::Socket::SSL client with scoped Bearer auth and retries

use v5.36;

# VERSION

use Moo;
use Feature::Compat::Try;
use HTTP::Tiny;
use IO::Socket::SSL ();
use JSON::MaybeXS   qw(decode_json);
use POSIX           qw(isfinite);
use Scalar::Util    qw(looks_like_number);
use Time::HiRes     qw(sleep);
use Types::Standard qw(Int Maybe Object Str);

use AI::SaveTheModels::Security qw(assert_https_url is_hf_url is_https_url sanitize_print);
use AI::SaveTheModels::Types    qw(FiniteNonNegNum);

has timeout => (
    is      => 'ro',
    isa     => Int,
    default => sub {30},
    # Security invariant (SEC-16): Guard coercion against refs/NaN/Inf before int().
    coerce => sub {
        return 30 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        return $v < 5 ? 5 : $v;
    },
);

has retries => (
    is      => 'ro',
    isa     => Int,
    default => sub {3},
    coerce  => sub {
        return 3 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        return $v < 1 ? 1 : $v;
    },
);

has backoff_base => (
    is      => 'ro',
    isa     => FiniteNonNegNum,
    default => sub {1},
);

has max_redirects => (
    is      => 'ro',
    isa     => Int,
    default => sub {5},
);

# Security invariant (SEC-09): Cap in-memory buffered HTTP response size (default 64 MiB)
# to prevent OOM DoS from untrusted or compromised metadata API endpoints.
has max_response_bytes => (
    is      => 'ro',
    isa     => Int,
    default => sub { 64 * 1024 * 1024 },
);

has hf_token => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { $ENV{HF_TOKEN} },
);

has agent => (
    is      => 'ro',
    isa     => Str,
    default => sub {'AI-SaveTheModels/2.0'},
);

has ua => (
    is      => 'lazy',
    isa     => Object,
    builder => '_build_ua',
);

=for protocol
HTTP::Tiny's built-in redirect follower is disabled (`max_redirect => 0`) so
this client controls every hop in `request`: RFC 3986 protocol-relative
`//host/...` targets resolve to `https://host/...` (while `///...` is
rejected), origin-relative and path-relative targets resolve against the
current HTTPS origin, and `assert_https_url` re-runs on each hop up to
`max_redirects` (for HTTP 301, 302, 303, 307, and 308). Buffered non-HEAD
responses without a caller-supplied `data_callback` install a bounded
streaming callback capped at `max_response_bytes` (default 64 MiB). Retries
use capped exponential backoff (max 60 s) for 5xx, 408, 429, and transient
599 failures, returning immediately on other 4xx responses and deterministic
599 TLS/symlink/size-limit failures.

=cut

=for security
All transport uses mandatory TLS verification (`verify_SSL => 1`) and strict
`https://` enforcement on both initial and redirect URLs. `HF_TOKEN` is
injected as `Authorization: Bearer <token>` only when `is_hf_url($url)` holds,
so cross-origin redirects strip credentials automatically; tokens containing
any ASCII control byte (`\x00-\x1f`, `\x7f`) are rejected outright to prevent
header injection. Attribute coercions pass refs, `NaN`, and `Inf` through
unmodified so `Types::Standard::Int` rejects them instead of truncating, and
every URL, reason phrase, and JSON error emitted in diagnostics passes through
`sanitize_print`.

=cut

#-----------------------------------------------------------------------------
# Purpose : Construct the underlying HTTP::Tiny user agent with strict TLS
#           verification and manual redirect handling.
# Args    : $self - AI::SaveTheModels::HTTP instance.
# Returns : Configured HTTP::Tiny object.
# Throws  : Nothing directly.
#-----------------------------------------------------------------------------
sub _build_ua ($self) {
    return HTTP::Tiny->new(
        agent        => $self->agent,
        timeout      => $self->timeout,
        verify_SSL   => 1,
        max_redirect => 0,    # Handled manually to enforce HTTPS + scoped auth on every hop
    );
}

#-----------------------------------------------------------------------------
# Purpose : Build per-request headers, attaching scoped HF_TOKEN Bearer auth
#           only for verified Hugging Face HTTPS URLs.
# Args    : $self  - AI::SaveTheModels::HTTP instance.
#           $url   - Target URL for the current hop (initial or redirect).
#           $extra - Optional HashRef of caller-supplied headers (default {}).
# Returns : Shallow-copied HashRef of HTTP headers for this hop.
# Throws  : Dies if HF_TOKEN contains ASCII control characters.
#-----------------------------------------------------------------------------
sub _headers_for_url ( $self, $url, $extra = {} ) {
    my %hdr = ( %{$extra} );
    if ( is_hf_url($url) && defined $self->hf_token && length $self->hf_token ) {
        my $tok = $self->hf_token;
        # Security invariant (SEC-17): Reject all ASCII control bytes in Bearer tokens.
        die "ERROR: HF_TOKEN contains invalid control characters.\n"
          if $tok =~ /[\x00-\x1f\x7f]/;
        $hdr{Authorization} = "Bearer $tok";
    }
    return \%hdr;
}

#-----------------------------------------------------------------------------
# Purpose : Resolve a redirect Location header against the current HTTPS URL
#           according to RFC 3986 rules.
# Args    : $base_url - Current hop's absolute https:// URL.
#           $location - Raw Location response header value.
# Returns : Resolved URL string, or undef if empty or malformed (e.g. ///...).
# Throws  : Nothing directly.
#-----------------------------------------------------------------------------
sub _resolve_redirect ( $base_url, $location ) {
    return unless defined $location && length $location;
    return $location if $location =~ m{\Ahttps?://}i;
    # Security invariant (SEC-09): Resolve RFC 3986 protocol-relative //host redirects
    # to https://host before checking origin-relative /path so cross-origin auth is stripped.
    return                      if $location =~ m{\A///};
    return 'https:' . $location if $location =~ m{\A//[^/]};
    if ( $base_url =~ m{\A(https://[^/]+)(/.*)?\z}i ) {
        my ( $origin, $path ) = ( $1, $2 // '/' );
        if ( $location =~ m{\A/} ) {
            return $origin . $location;
        }
        $path =~ s{[^/]*\z}{};    # Drop trailing filename segment before appending relative ref
        return $origin . $path . $location;
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Execute an HTTPS request with manual redirect following, scoped
#           Hugging Face Bearer auth, optional streaming callback, response
#           size capping, and capped exponential-backoff retries.
# Args    : $self   - AI::SaveTheModels::HTTP instance.
#           $method - HTTP method string (e.g. 'GET', 'HEAD').
#           $url    - Initial HTTPS URL (validated by assert_https_url).
#           %opts   - Optional named arguments:
#                     retries       => Int (overrides client retries; min 1)
#                     headers       => HashRef of extra request headers
#                     data_callback => CodeRef passed to HTTP::Tiny
#                     max_bytes     => Int|undef (overrides max_response_bytes)
# Returns : HTTP::Tiny response HashRef from the final attempt/hop.
# Throws  : Dies on non-HTTPS URL/redirect, control bytes in HF_TOKEN, or
#           caller data_callback exceptions.
#-----------------------------------------------------------------------------
sub request ( $self, $method, $url, %opts ) {
    # Phase 1: Validate target URL and normalize per-request retry/size options.
    assert_https_url($url);

    my $max_attempts = $opts{retries} // $self->retries;
    $max_attempts = 1 if $max_attempts < 1;
    my $extra_headers = $opts{headers} // {};
    my $data_cb       = $opts{data_callback};
    my $max_bytes     = exists $opts{max_bytes} ? $opts{max_bytes} : $self->max_response_bytes;

    # Phase 2: Attempt loop with manual redirect resolution per attempt.
    my $last_res;
    for my $attempt ( 1 .. $max_attempts ) {
        my $cur_url = $url;
        my $hops    = 0;
        my $res;

        while (1) {
            assert_https_url( $cur_url, 'redirect URL' );
            my $req_opts = { headers => $self->_headers_for_url( $cur_url, $extra_headers ), };

            my $buf       = '';
            my $cb_called = 0;
            my $bounded
              = (   !defined($data_cb)
                  && uc($method) ne 'HEAD'
                  && defined($max_bytes)
                  && $max_bytes > 0 ) ? 1 : 0;

            # Install caller callback or bounded in-memory accumulator.
            if ( defined $data_cb ) {
                $req_opts->{data_callback} = $data_cb;
            }
            elsif ($bounded) {
                # Security invariant (SEC-09): Enforce streaming byte cap on buffered responses.
                $req_opts->{data_callback} = sub ( $chunk, $response ) {
                    $cb_called = 1;
                    my $st = $response->{status} // 0;
                    return if $st >= 300 && $st < 400;    # Ignore redirect bodies
                    if ( length($buf) + length($chunk) > $max_bytes ) {
                        die
                          "ERROR: HTTP response exceeded maximum allowed size ($max_bytes bytes)\n";
                    }
                    $buf .= $chunk;
                };
            }

            $res = $self->ua->request( $method, $cur_url, $req_opts );

            # Reattach buffered body or reject oversized unstreamed mock responses.
            if ($bounded) {
                my $st = $res->{status} // 0;
                if ( $cb_called && $st != 599 ) {
                    $res->{content} = $buf;
                }
                elsif ( !$cb_called && $st != 599 && length( $res->{content} // '' ) > $max_bytes )
                {
                    $res = {
                        success => 0,
                        status  => 599,
                        reason  => 'Internal Exception',
                        headers => {},
                        content =>
                          "ERROR: HTTP response exceeded maximum allowed size ($max_bytes bytes)\n",
                    };
                }
            }

            # Follow 301/302/303/307/308 hops manually while enforcing HTTPS.
            my $status = $res->{status} // 0;
            if (   $status == 301
                || $status == 302
                || $status == 303
                || $status == 307
                || $status == 308 )
            {
                my $loc = $res->{headers}{location};
                last unless defined $loc && $hops < $self->max_redirects;
                my $next = _resolve_redirect( $cur_url, $loc );
                die "ERROR: Refusing non-HTTPS redirect to '"
                  . sanitize_print( $next // $loc ) . "'\n"
                  unless is_https_url($next);
                $cur_url = $next;
                $hops++;
                next;
            }
            last;
        }

        # Phase 3: Classify outcome and apply capped exponential backoff on retryable errors.
        $last_res = $res;
        my $status = $res->{status} // 0;
        return $res if $res->{success} || ( $status >= 200 && $status < 400 );

        # Do not retry deterministic client errors (except 408 / 429)
        if ( $status >= 400 && $status < 500 && $status != 408 && $status != 429 ) {
            return $res;
        }

   # Security invariant (SEC-09): Do not retry deterministic 599 TLS, symlink, or size-limit errors.
        if ( $status == 599 ) {
            my $err_body = $res->{content} // '';
            return $res
              if $err_body
              =~ /(?:\AERROR:|SSL|TLS|certificate|Refusing symlink|exceeded maximum allowed size)/i;
        }

        if ( $attempt < $max_attempts && $self->backoff_base > 0 ) {
            my $delay = $self->backoff_base * ( 2**( $attempt - 1 ) );
            $delay = 60 if $delay > 60;
            sleep($delay);
        }
    }

    return $last_res;
}

#-----------------------------------------------------------------------------
# Purpose : Convenience wrapper issuing an HTTPS GET request.
# Args    : $self - AI::SaveTheModels::HTTP instance.
#           $url  - Target HTTPS URL.
#           %opts - Request options forwarded verbatim to request().
# Returns : HTTP::Tiny response HashRef.
# Throws  : Propagates exceptions from request().
#-----------------------------------------------------------------------------
sub get ( $self, $url, %opts ) {
    return $self->request( 'GET', $url, %opts );
}

#-----------------------------------------------------------------------------
# Purpose : Convenience wrapper issuing an HTTPS HEAD request.
# Args    : $self - AI::SaveTheModels::HTTP instance.
#           $url  - Target HTTPS URL.
#           %opts - Request options forwarded verbatim to request().
# Returns : HTTP::Tiny response HashRef.
# Throws  : Propagates exceptions from request().
#-----------------------------------------------------------------------------
sub head ( $self, $url, %opts ) {
    return $self->request( 'HEAD', $url, %opts );
}

#-----------------------------------------------------------------------------
# Purpose : Fetch an HTTPS endpoint with Accept: application/json and decode
#           the JSON response body with sanitized error diagnostics.
# Args    : $self - AI::SaveTheModels::HTTP instance.
#           $url  - Target HTTPS URL.
#           %opts - Optional request arguments forwarded to get().
# Returns : Decoded Perl data structure from JSON::MaybeXS::decode_json.
# Throws  : Dies on non-success HTTP status (including HTTP 599 detail) or
#           malformed JSON payloads.
#-----------------------------------------------------------------------------
sub get_json ( $self, $url, %opts ) {
    # Phase 1: Issue GET with Accept: application/json merged under caller headers.
    my $headers = {
        Accept => 'application/json',
        %{ $opts{headers} // {} },
    };
    my $res = $self->get( $url, %opts, headers => $headers );
    if ( !$res->{success} ) {
        my $st  = $res->{status} // 0;
        my $rsn = sanitize_print( $res->{reason} // 'HTTP error' );
        # Security invariant (SEC-09): Surface HTTP::Tiny 599 internal/TLS error details.
        my $detail
          = ( $st == 599 && defined( $res->{content} ) && length( $res->{content} ) )
          ? ': ' . sanitize_print( $res->{content} )
          : '';
        die "HTTP $st ($rsn)$detail for " . sanitize_print($url) . "\n";
    }

    # Phase 2: Decode JSON payload and sanitize parser exceptions before dying.
    my $raw = $res->{content} // '';
    my $decoded;
    try {
        $decoded = decode_json($raw);
    }
    catch ($e) {
        chomp $e;
        # Security invariant (SEC-15): Sanitize JSON error payload before emitting diagnostics.
        die "JSON decode failed for " . sanitize_print($url) . ": " . sanitize_print($e) . "\n";
    }
    return $decoded;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::HTTP - HTTPS-only HTTP::Tiny + IO::Socket::SSL client with scoped Bearer auth and retries

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::HTTP> distributed as part of
L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::HTTP;

    my $http = AI::SaveTheModels::HTTP->new(
        timeout            => 30,
        retries            => 3,
        max_response_bytes => 64 * 1024 * 1024,
    );

    my $data = $http->get_json('https://huggingface.co/api/models/org/repo');
    my $head = $http->head('https://example.org/model.gguf');

    my $res = $http->get(
        'https://huggingface.co/org/repo/resolve/main/model.gguf',
        data_callback => sub ( $chunk, $response ) {
            # Stream chunk directly to disk
        },
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::HTTP> wraps L<HTTP::Tiny> and L<IO::Socket::SSL> with
mandatory TLS certificate verification, strict C<https://> enforcement on the
initial request and every redirect hop, scoped C<HF_TOKEN> Bearer
authentication limited strictly to C<https://huggingface.co>, bounded
in-memory buffering (64 MiB default), and capped exponential-backoff retries.

Automatic redirects inside L<HTTP::Tiny> are disabled so each hop can be
resolved per RFC 3986 (including protocol-relative C<//host/...> targets
resolved to C<https://host/...> while rejecting C<///...>) and stripped of
Hugging Face credentials whenever redirected off-origin.

=head1 ATTRIBUTES

=over 4

=item C<timeout>

Read-only integer request timeout in seconds. Defaults to C<30>; coerced values
below C<5> are clamped to C<5>. References, C<NaN>, and C<Inf> are passed
through unmodified so the C<Int> type constraint rejects them.

=item C<retries>

Read-only integer maximum number of attempts for retryable failures. Defaults
to C<3>; coerced values below C<1> are clamped to C<1>. References, C<NaN>, and
C<Inf> are rejected by the C<Int> type constraint.

=item C<backoff_base>

Read-only L<AI::SaveTheModels::Types/FiniteNonNegNum> base delay in seconds for
exponential backoff (C<backoff_base * 2 ** (attempt - 1)>, capped at C<60>
seconds). Defaults to C<1>. Set to C<0> to disable sleeping between retries.

=item C<max_redirects>

Read-only integer maximum number of HTTP redirect hops followed per attempt.
Defaults to C<5>.

=item C<max_response_bytes>

Read-only integer cap on buffered non-HEAD response bodies when no caller
C<data_callback> is supplied. Defaults to C<67108864> (64 MiB) to mitigate
out-of-memory denial of service from oversized responses.

=item C<hf_token>

Read-only optional string Bearer token injected only for verified Hugging Face
HTTPS URLs. Defaults to C<$ENV{HF_TOKEN}>.

=item C<agent>

Read-only HTTP C<User-Agent> string. Defaults to C<'AI-SaveTheModels/2.0'>.

=item C<ua>

Lazily built read-only user agent object (defaults to L<HTTP::Tiny> configured
with C<< verify_SSL => 1 >> and C<< max_redirect => 0 >>). Injectable for
offline unit tests.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $http->request( $method, $url, %opts ) >>

Executes an HTTPS request with manual redirect handling, scoped Bearer auth,
streaming byte-cap enforcement, and retries. Accepts optional named arguments:
C<retries>, C<headers>, C<data_callback>, and C<max_bytes>. Returns the final
L<HTTP::Tiny> response hashref.

=item C<< $http->get( $url, %opts ) >>

Convenience wrapper calling C<< $http->request( 'GET', $url, %opts ) >>.

=item C<< $http->head( $url, %opts ) >>

Convenience wrapper calling C<< $http->request( 'HEAD', $url, %opts ) >>.

=item C<< $http->get_json( $url, %opts ) >>

Issues an HTTPS C<GET> request with C<< Accept => 'application/json' >> and
returns the decoded JSON data structure. Surfaces sanitized HTTP C<599>
TLS/callback diagnostics and sanitizes JSON parse error messages.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: HF_TOKEN contains invalid control characters.>

Thrown when C<hf_token> contains any ASCII control byte
(C<\x00-\x1f> or C<\x7f>), preventing HTTP header injection.

=item C<ERROR: Refusing non-HTTPS ...>

Thrown by L<AI::SaveTheModels::Security/assert_https_url> on non-HTTPS initial
URLs or redirects whose resolved target is not C<https://> (including
malformed C<///> protocol-relative redirects).

=item C<ERROR: HTTP response exceeded maximum allowed size (E<lt>nE<gt> bytes)>

Raised when a buffered response exceeds C<max_response_bytes> (or per-call
C<max_bytes>). Treated as a deterministic HTTP C<599> failure and not retried.

=item C<HTTP E<lt>statusE<gt> (E<lt>reasonE<gt>)[: E<lt>detailE<gt>] for E<lt>urlE<gt>>

Thrown by C<get_json> on non-success HTTP responses. For client-side HTTP
C<599> errors, the sanitized diagnostic content from C<< $res->{content} >> is
appended.

=item C<JSON decode failed for E<lt>urlE<gt>: E<lt>errorE<gt>>

Thrown by C<get_json> when JSON decoding fails; both the URL and error text are
sanitized via L<AI::SaveTheModels::Security/sanitize_print>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

=over 4

=item C<HF_TOKEN>

Optional Hugging Face personal access token read as the default value for
C<hf_token>. Sent exclusively to URLs accepted by
L<AI::SaveTheModels::Security/is_hf_url>.

=back

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<POSIX>, L<Scalar::Util>, L<Time::HiRes>.

=item *

CPAN modules: L<Feature::Compat::Try>, L<HTTP::Tiny>, L<IO::Socket::SSL>,
L<JSON::MaybeXS>, L<Moo>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Security>,
L<AI::SaveTheModels::Types>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

Retries are performed synchronously with L<Time::HiRes/sleep>; callers needing
concurrent multi-file transfers should use
L<AI::SaveTheModels::Transfer::Pool>.

=item *

Buffered responses exceeding C<max_response_bytes> fail with HTTP C<599>; pass
a custom C<data_callback> or higher C<max_bytes> when downloading large
artifacts.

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

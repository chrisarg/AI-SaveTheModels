package AI::SaveTheModels::HTTP;
# ABSTRACT: HTTPS-only HTTP::Tiny + IO::Socket::SSL client with scoped Bearer auth and retries

use v5.36;

# VERSION

use Moo;
use Feature::Compat::Try;
use HTTP::Tiny;
use IO::Socket::SSL ();
use JSON::MaybeXS qw(decode_json);
use POSIX qw(isfinite);
use Scalar::Util qw(looks_like_number);
use Time::HiRes qw(sleep);
use Types::Standard qw(Int Maybe Object Str);

use AI::SaveTheModels::Security qw(assert_https_url is_hf_url is_https_url sanitize_print);
use AI::SaveTheModels::Types qw(FiniteNonNegNum);

has timeout => (
    is      => 'ro',
    isa     => Int,
    default => sub { 30 },
    # Security invariant (SEC-16): Guard coercion against refs/NaN/Inf before int().
    coerce  => sub {
        return 30 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        return $v < 5 ? 5 : $v;
    },
);

has retries => (
    is      => 'ro',
    isa     => Int,
    default => sub { 3 },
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
    default => sub { 1 },
);

has max_redirects => (
    is      => 'ro',
    isa     => Int,
    default => sub { 5 },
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
    default => sub { 'AI-SaveTheModels/2.0' },
);

has ua => (
    is      => 'lazy',
    isa     => Object,
    builder => '_build_ua',
);

sub _build_ua ($self) {
    return HTTP::Tiny->new(
        agent        => $self->agent,
        timeout      => $self->timeout,
        verify_SSL   => 1,
        max_redirect => 0,    # Handled manually to enforce HTTPS + scoped auth on every hop
    );
}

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

sub _resolve_redirect ( $base_url, $location ) {
    return unless defined $location && length $location;
    return $location if $location =~ m{\Ahttps?://}i;
    # Security invariant (SEC-09): Resolve RFC 3986 protocol-relative //host redirects
    # to https://host before checking origin-relative /path so cross-origin auth is stripped.
    return if $location =~ m{\A///};
    return 'https:' . $location if $location =~ m{\A//[^/]};
    if ( $base_url =~ m{\A(https://[^/]+)(/.*)?\z}i ) {
        my ( $origin, $path ) = ( $1, $2 // '/' );
        if ( $location =~ m{\A/} ) {
            return $origin . $location;
        }
        $path =~ s{[^/]*\z}{};
        return $origin . $path . $location;
    }
    return;
}

sub request ( $self, $method, $url, %opts ) {
    assert_https_url($url);

    my $max_attempts = $opts{retries} // $self->retries;
    $max_attempts = 1 if $max_attempts < 1;
    my $extra_headers = $opts{headers} // {};
    my $data_cb       = $opts{data_callback};
    my $max_bytes     = exists $opts{max_bytes} ? $opts{max_bytes} : $self->max_response_bytes;

    my $last_res;
    for my $attempt ( 1 .. $max_attempts ) {
        my $cur_url = $url;
        my $hops    = 0;
        my $res;

        while (1) {
            assert_https_url( $cur_url, 'redirect URL' );
            my $req_opts = {
                headers => $self->_headers_for_url( $cur_url, $extra_headers ),
            };

            my $buf       = '';
            my $cb_called = 0;
            my $bounded   = ( !defined($data_cb) && uc($method) ne 'HEAD' && defined($max_bytes) && $max_bytes > 0 ) ? 1 : 0;

            if ( defined $data_cb ) {
                $req_opts->{data_callback} = $data_cb;
            }
            elsif ($bounded) {
                # Security invariant (SEC-09): Enforce streaming byte cap on buffered responses.
                $req_opts->{data_callback} = sub ( $chunk, $response ) {
                    $cb_called = 1;
                    my $st = $response->{status} // 0;
                    return if $st >= 300 && $st < 400;
                    if ( length($buf) + length($chunk) > $max_bytes ) {
                        die "ERROR: HTTP response exceeded maximum allowed size ($max_bytes bytes)\n";
                    }
                    $buf .= $chunk;
                };
            }

            $res = $self->ua->request( $method, $cur_url, $req_opts );

            if ($bounded) {
                my $st = $res->{status} // 0;
                if ( $cb_called && $st != 599 ) {
                    $res->{content} = $buf;
                }
                elsif ( !$cb_called && $st != 599 && length( $res->{content} // '' ) > $max_bytes ) {
                    $res = {
                        success => 0,
                        status  => 599,
                        reason  => 'Internal Exception',
                        headers => {},
                        content => "ERROR: HTTP response exceeded maximum allowed size ($max_bytes bytes)\n",
                    };
                }
            }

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
              if $err_body =~ /(?:\AERROR:|SSL|TLS|certificate|Refusing symlink|exceeded maximum allowed size)/i;
        }

        if ( $attempt < $max_attempts && $self->backoff_base > 0 ) {
            my $delay = $self->backoff_base * ( 2**( $attempt - 1 ) );
            $delay = 60 if $delay > 60;
            sleep($delay);
        }
    }

    return $last_res;
}

sub get ( $self, $url, %opts ) {
    return $self->request( 'GET', $url, %opts );
}

sub head ( $self, $url, %opts ) {
    return $self->request( 'HEAD', $url, %opts );
}

sub get_json ( $self, $url, %opts ) {
    my $headers = {
        Accept => 'application/json',
        %{ $opts{headers} // {} },
    };
    my $res = $self->get( $url, %opts, headers => $headers );
    if ( !$res->{success} ) {
        my $st  = $res->{status} // 0;
        my $rsn = sanitize_print( $res->{reason} // 'HTTP error' );
        # Security invariant (SEC-09): Surface HTTP::Tiny 599 internal/TLS error details.
        my $detail =
          ( $st == 599 && defined( $res->{content} ) && length( $res->{content} ) )
          ? ': ' . sanitize_print( $res->{content} )
          : '';
        die "HTTP $st ($rsn)$detail for " . sanitize_print($url) . "\n";
    }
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

=head1 NAME

AI::SaveTheModels::HTTP - HTTPS-only HTTP client with Hugging Face token scoping

=head1 DESCRIPTION

Wraps L<HTTP::Tiny> and L<IO::Socket::SSL> with mandatory TLS verification,
strict C<https://> enforcement across redirect hops, scoped C<HF_TOKEN>
injection limited exclusively to C<https://huggingface.co>, exponential backoff
retries, and injectable C<ua> support for offline unit tests.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

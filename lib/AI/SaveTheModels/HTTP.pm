package AI::SaveTheModels::HTTP;
# ABSTRACT: HTTPS-only HTTP::Tiny + IO::Socket::SSL client with scoped Bearer auth and retries

use v5.36;

# VERSION

use Moo;
use Feature::Compat::Try;
use HTTP::Tiny;
use IO::Socket::SSL ();
use JSON::MaybeXS qw(decode_json);
use Time::HiRes qw(sleep);
use Types::Standard qw(Int Maybe Num Object Str);

use AI::SaveTheModels::Security qw(assert_https_url is_hf_url is_https_url sanitize_print);

has timeout => (
    is      => 'ro',
    isa     => Int,
    default => sub { 30 },
    coerce  => sub { my $v = int( $_[0] // 30 ); $v < 5 ? 5 : $v },
);

has retries => (
    is      => 'ro',
    isa     => Int,
    default => sub { 3 },
    coerce  => sub { my $v = int( $_[0] // 3 ); $v < 1 ? 1 : $v },
);

has backoff_base => (
    is      => 'ro',
    isa     => Num,
    default => sub { 1 },
);

has max_redirects => (
    is      => 'ro',
    isa     => Int,
    default => sub { 5 },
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
        die "ERROR: HF_TOKEN contains invalid control characters.\n"
          if $tok =~ /[\x00\r\n]/;
        $hdr{Authorization} = "Bearer $tok";
    }
    return \%hdr;
}

sub _resolve_redirect ( $base_url, $location ) {
    return unless defined $location && length $location;
    return $location if $location =~ m{\Ahttps?://}i;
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
            $req_opts->{data_callback} = $data_cb if defined $data_cb;

            $res = $self->ua->request( $method, $cur_url, $req_opts );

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
        die "HTTP $st ($rsn) for " . sanitize_print($url) . "\n";
    }
    my $raw = $res->{content} // '';
    my $decoded;
    try {
        $decoded = decode_json($raw);
    }
    catch ($e) {
        chomp $e;
        die "JSON decode failed for " . sanitize_print($url) . ": $e\n";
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

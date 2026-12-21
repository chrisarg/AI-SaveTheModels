package AI::SaveTheModels::Downloader::HTTPTiny;
# ABSTRACT: Pure-Perl HTTP::Tiny streaming Range-resume fallback downloader

use v5.36;

# VERSION

use Moo;
use File::Basename qw(dirname);
use File::Path qw(make_path);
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

sub name ($self)            { return 'http_tiny'; }
sub supports_resume ($self) { return 1; }
sub check_available ($self) { return 1; }

sub download_file ( $self, $url, $part_path, %opts ) {
    assert_https_url($url);
    assert_not_symlink($part_path);

    my $dir = dirname($part_path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;

    my $resume   = exists $opts{resume} ? $opts{resume} : 1;
    my $existing = file_size_nosymlink($part_path) // 0;
    my %headers;
    my $want_resume = ( $resume && $existing > 0 ) ? 1 : 0;
    $headers{Range} = "bytes=$existing-" if $want_resume;

    my $fh;
    my $bytes_written = $want_resume ? $existing : 0;
    my $on_chunk      = $opts{on_chunk};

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

    # Handle zero-byte valid responses where data_callback was never invoked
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

    if ( $status == 200 || $status == 206 ) {
        return { ok => 1, http_code => $status, exit_code => 0, reset_range => 0, error => '' };
    }

    if ( $status == 416 ) {
        return {
            ok          => 0,
            http_code   => 416,
            exit_code   => 33,
            reset_range => 1,
            error       => 'HTTP 416 Range Not Satisfiable',
        };
    }

    # Security invariant (SEC-09): Surface HTTP::Tiny 599 TLS/callback diagnostic details.
    my $detail =
      ( $status == 599 && defined( $res->{content} ) && length( $res->{content} ) )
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

=head1 NAME

AI::SaveTheModels::Downloader::HTTPTiny - Pure-Perl streaming HTTP::Tiny fallback downloader

=head1 DESCRIPTION

Provides a zero-external-binary streaming downloader implementing
L<AI::SaveTheModels::Role::Downloader> over L<AI::SaveTheModels::HTTP>,
complete with HTTP Range resumption (206 Partial Content), 200 full-restart
handling, and HTTP 416 reset signaling.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

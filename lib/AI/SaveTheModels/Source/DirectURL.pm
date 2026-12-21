package AI::SaveTheModels::Source::DirectURL;
# ABSTRACT: Direct HTTPS artifact source driver with HEAD size and optional HF metadata resolution

use v5.36;

# VERSION

use Moo;
use File::Basename qw(basename);
use File::Spec;
use Types::Standard qw(InstanceOf Maybe);

use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Security qw(assert_https_url is_hf_url safe_filename safe_name sanitize_print);

with 'AI::SaveTheModels::Role::Source';

has http => (
    is      => 'ro',
    isa     => InstanceOf ['AI::SaveTheModels::HTTP'],
    default => sub { AI::SaveTheModels::HTTP->new },
);

has huggingface => (
    is      => 'ro',
    isa     => Maybe [ InstanceOf ['AI::SaveTheModels::Source::HuggingFace'] ],
    default => sub { undef },
);

sub source_name ($self) { return 'direct_url'; }

sub _resolve_one_meta ( $self, $url, $sha = '' ) {
    assert_https_url($url);
    if ( is_hf_url($url) && defined $self->huggingface ) {
        return $self->huggingface->resolve_url_meta( $url, $sha );
    }
    my $res = $self->http->head($url);
    my $sz;
    if ( $res && $res->{success} ) {
        my $cl = $res->{headers}{'content-length'};
        $cl = $cl->[-1] if ref($cl) eq 'ARRAY';
        $sz = $1 + 0 if defined $cl && !ref($cl) && $cl =~ /\A([0-9]+)\z/;
    }
    return ( $sz, lc( $sha // '' ) );
}

sub resolve_files ( $self, $model_spec, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $id         = safe_name( $model_spec->id, 'model id' );
    my $m_dir      = File::Spec->catdir( $models_dir, $id );

    my @items;
    if ( @{ $model_spec->files } ) {
        my %seen_fname;
        for my $f ( @{ $model_spec->files } ) {
            my $url = $f->{url}
              or die "ERROR: Model '$id' file entry requires 'url'.\n";
            assert_https_url($url);
            my $fname = $f->{filename};
            if ( !defined $fname || !length $fname ) {
                ( my $clean = $url ) =~ s/[?#].*\z//;
                $fname = basename($clean);
            }
            $fname = safe_filename( $fname, 'file filename' );
            my ( $sz, $sha ) = $self->_resolve_one_meta( $url, $f->{sha256} // '' );
            my $raw_sz = $f->{size} // $sz;
            my $norm_sz =
              ( defined($raw_sz) && !ref($raw_sz) && $raw_sz =~ /\A[0-9]+\z/ )
              ? ( $raw_sz + 0 )
              : undef;
            my $dest = File::Spec->catfile( $m_dir, $fname );
            # Security invariant (SEC-14): Reject conflicting basename/case collisions across files.
            my $fkey = lc($fname);
            if ( my $prev = $seen_fname{$fkey} ) {
                if ( $prev->{url} ne $url || ( $prev->{sha256} // '' ) ne ( $sha // '' ) ) {
                    die "ERROR: Destination filename collision in model '$id': '"
                      . sanitize_print($fname) . "' ("
                      . sanitize_print($url) . " vs "
                      . sanitize_print( $prev->{url} ) . ").\n";
                }
                next;
            }
            my $item = {
                model_id => $id,
                source   => $self->source_name,
                repo     => '',
                rel_path => $fname,
                url      => $url,
                dest     => $dest,
                size     => $norm_sz,
                sha256   => $sha // '',
            };
            $seen_fname{$fkey} = $item;
            push @items, $item;
        }
    }
    else {
        my $url = $model_spec->model_url
          or die "ERROR: Model '$id' (direct_url) requires 'model_url' or 'files'.\n";
        assert_https_url($url);
        my $fname = $model_spec->filename;
        if ( !defined $fname || !length $fname ) {
            ( my $clean = $url ) =~ s/[?#].*\z//;
            $fname = basename($clean);
        }
        $fname = safe_filename( $fname, 'direct_url filename' );
        my ( $sz, $sha ) = $self->_resolve_one_meta( $url, $model_spec->sha256 );
        push @items, {
            model_id => $id,
            source   => $self->source_name,
            repo     => '',
            rel_path => $fname,
            url      => $url,
            dest     => File::Spec->catfile( $m_dir, $fname ),
            size     => $sz,
            sha256   => $sha // '',
        };
    }

    return {
        files        => \@items,
        model_dir    => $m_dir,
        default_file => $items[0]{dest} // '',
        mmproj       => '',
        aux          => {},
    };
}

sub discover ( $self, %opts ) {
    return {
        candidates => [],
        stats      => { candidates => 0, known => 0, gated => 0, license => 0, regex => 0, total_bytes => 0 },
        warnings   => ['DirectURL source does not support remote catalog discovery'],
        queries    => [],
    };
}

sub verify_hash ( $self, $repo, $rel_path, $expected_sha256, %opts ) {
    return { status => 'UNAVAILABLE', source => $self->source_name, remote => '' };
}

=head1 NAME

AI::SaveTheModels::Source::DirectURL - Direct HTTPS model artifact resolver

=head1 DESCRIPTION

Resolves standalone HTTPS model URLs (including C<sd_single> and custom
C<direct_url> / C<generic> file lists), using HTTP C<HEAD> for byte sizes and
delegating to L<AI::SaveTheModels::Source::HuggingFace> for C<lfs.oid> digests
when URLs originate from C<https://huggingface.co>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

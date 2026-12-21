package AI::SaveTheModels::Source::DirectURL;
# ABSTRACT: Direct HTTPS artifact source driver with HEAD size and optional HF metadata resolution

use v5.36;

# VERSION

use Moo;
use File::Basename qw(basename);
use File::Spec;
use Types::Standard qw(InstanceOf Maybe);

use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Security
  qw(assert_https_url is_hf_url safe_filename safe_name sanitize_print);

with 'AI::SaveTheModels::Role::Source';

has http => (
    is      => 'ro',
    isa     => InstanceOf ['AI::SaveTheModels::HTTP'],
    default => sub { AI::SaveTheModels::HTTP->new },
);

has huggingface => (
    is      => 'ro',
    isa     => Maybe [ InstanceOf ['AI::SaveTheModels::Source::HuggingFace'] ],
    default => sub {undef},
);

=for security
Every target URL is validated via `assert_https_url`, model IDs and filenames
are checked with `safe_name`/`safe_filename` (rejecting path traversal, NTFS
ADS colons, and Windows reserved device names), and multi-file entries reject
exact or case-folded destination collisions (`SEC-14`) unless URL and SHA256
match identically. Content-Length headers and configured file sizes are
normalized strictly to non-negative ASCII integers (`[0-9]+`).

=cut

# Role::Source identifier accessor.
sub source_name ($self) { return 'direct_url'; }

#-----------------------------------------------------------------------------
# Purpose : Resolve byte size and SHA256 metadata for a single HTTPS URL,
#           delegating to HuggingFace for lfs.oid digests when applicable.
# Args    : $self - AI::SaveTheModels::Source::DirectURL instance.
#           $url  - Target HTTPS URL.
#           $sha  - Optional explicit SHA256 hex digest (default '').
# Returns : 2-element list: ( $size_or_undef, $lowercased_sha ).
# Throws  : Dies if $url is not HTTPS.
#-----------------------------------------------------------------------------
sub _resolve_one_meta ( $self, $url, $sha = '' ) {
    assert_https_url($url);
    if ( is_hf_url($url) && defined $self->huggingface ) {
        return $self->huggingface->resolve_url_meta( $url, $sha );
    }
    my $res = $self->http->head($url);
    my $sz;
    if ( $res && $res->{success} ) {
        my $cl = $res->{headers}{'content-length'};
        $cl = $cl->[-1] if ref($cl) eq 'ARRAY';    # Use final header if server repeated it
        $sz = $1 + 0    if defined $cl && !ref($cl) && $cl =~ /\A([0-9]+)\z/;
    }
    return ( $sz, lc( $sha // '' ) );
}

#-----------------------------------------------------------------------------
# Purpose : Resolve a DirectURL (or multi-file custom) model specification into
#           download item records with collision detection and ASCII size checks.
# Args    : $self       - AI::SaveTheModels::Source::DirectURL instance.
#           $model_spec - Model spec object with id, files, model_url, filename,
#                         and sha256 accessors.
#           %opts       - Optional named arguments:
#                         models_dir => Base destination directory (default '.')
# Returns : HashRef with keys files, model_dir, default_file, mmproj, and aux.
# Throws  : Dies on missing URLs, non-HTTPS URLs, unsafe filenames/IDs, or
#           conflicting case-folded destination filename collisions.
#-----------------------------------------------------------------------------
sub resolve_files ( $self, $model_spec, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $id         = safe_name( $model_spec->id, 'model id' );
    my $m_dir      = File::Spec->catdir( $models_dir, $id );

    my @items;
    if ( @{ $model_spec->files } ) {
        # Phase 1: Resolve multi-file entries with case-folded collision checks.
        my %seen_fname;
        for my $f ( @{ $model_spec->files } ) {
            my $url = $f->{url}
              or die "ERROR: Model '$id' file entry requires 'url'.\n";
            assert_https_url($url);
            my $fname = $f->{filename};
            if ( !defined $fname || !length $fname ) {
                ( my $clean = $url ) =~ s/[?#].*\z//;    # Strip query/fragment before basename
                $fname = basename($clean);
            }
            $fname = safe_filename( $fname, 'file filename' );
            my ( $sz, $sha ) = $self->_resolve_one_meta( $url, $f->{sha256} // '' );
            my $raw_sz = $f->{size} // $sz;
            my $norm_sz
              = ( defined($raw_sz) && !ref($raw_sz) && $raw_sz =~ /\A[0-9]+\z/ )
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
        # Phase 2: Resolve single model_url entry.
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
        push @items,
          { model_id => $id,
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

#-----------------------------------------------------------------------------
# Purpose : Stub Role::Source discovery method (DirectURL has no remote index).
# Args    : $self - AI::SaveTheModels::Source::DirectURL instance.
#           %opts - Ignored.
# Returns : Empty discovery result HashRef with explanatory warning.
# Throws  : Nothing directly.
#-----------------------------------------------------------------------------
sub discover ( $self, %opts ) {
    return {
        candidates => [],
        stats      =>
          { candidates => 0, known => 0, gated => 0, license => 0, regex => 0, total_bytes => 0 },
        warnings => ['DirectURL source does not support remote catalog discovery'],
        queries  => [],
    };
}

#-----------------------------------------------------------------------------
# Purpose : Stub Role::Source hash verifier (standalone URLs have no registry).
# Args    : $self            - AI::SaveTheModels::Source::DirectURL instance.
#           $repo            - Ignored repository slug.
#           $rel_path        - Ignored relative file path.
#           $expected_sha256 - Ignored digest.
#           %opts            - Ignored.
# Returns : HashRef with status => 'UNAVAILABLE'.
# Throws  : Nothing directly.
#-----------------------------------------------------------------------------
sub verify_hash ( $self, $repo, $rel_path, $expected_sha256, %opts ) {
    return { status => 'UNAVAILABLE', source => $self->source_name, remote => '' };
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Source::DirectURL - Direct HTTPS artifact source driver with HEAD size and optional HF metadata resolution

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Source::DirectURL>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Source::DirectURL;

    my $src = AI::SaveTheModels::Source::DirectURL->new(
        http        => $http,
        huggingface => $hf_driver,    # Optional; enables HF lfs.oid lookup
    );

    my $resolved = $src->resolve_files( $model_spec, models_dir => '/models' );
    for my $item ( @{ $resolved->{files} } ) {
        # $item->{url}, $item->{dest}, $item->{size}, $item->{sha256}
    }

=head1 DESCRIPTION

C<AI::SaveTheModels::Source::DirectURL> implements
L<AI::SaveTheModels::Role::Source> for standalone HTTPS model artifacts
(including C<sd_single> and custom C<direct_url> / C<generic> file lists).
For each URL it sends an HTTP C<HEAD> request to inspect C<Content-Length>, or
delegates to L<AI::SaveTheModels::Source::HuggingFace> for C<lfs.oid> digests
when the URL targets C<https://huggingface.co>.

In multi-file specs, exact and case-folded filename collisions with differing
URLs or SHA256 digests are rejected to prevent silent overwrites on
case-insensitive filesystems.

=head1 ATTRIBUTES

=over 4

=item C<http>

Read-only L<AI::SaveTheModels::HTTP> client used for C<HEAD> metadata probes.
Defaults to a new C<AI::SaveTheModels::HTTP> instance.

=item C<huggingface>

Read-only optional L<AI::SaveTheModels::Source::HuggingFace> driver used to
resolve C<lfs.oid> digests and sizes for Hugging Face URLs. Defaults to
C<undef>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $src->source_name >>

Returns C<'direct_url'>.

=item C<< $src->resolve_files( $model_spec, %opts ) >>

Resolves either C<< $model_spec->files >> or C<< $model_spec->model_url >> into
download items under C<< $opts{models_dir} // '.' >>. Returns a hashref with
keys C<files>, C<model_dir>, C<default_file>, C<mmproj>, and C<aux>.

=item C<< $src->discover( %opts ) >>

Returns an empty candidate list with a warning because standalone URLs have no
remote catalog index.

=item C<< $src->verify_hash( $repo, $rel_path, $expected_sha256, %opts ) >>

Returns C<< { status => 'UNAVAILABLE', source => 'direct_url', remote => '' } >>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Model 'E<lt>idE<gt>' file entry requires 'url'.>

Thrown when an entry in C<< $model_spec->files >> omits C<url>.

=item C<ERROR: Model 'E<lt>idE<gt>' (direct_url) requires 'model_url' or 'files'.>

Thrown when neither C<files> nor C<model_url> is configured.

=item C<ERROR: Destination filename collision in model 'E<lt>idE<gt>': ...>

Thrown when two entries in C<< $model_spec->files >> resolve to the same
filename (case-insensitively) with different URLs or SHA256 digests.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. HTTP transport settings
and C<HF_TOKEN> scoping are governed by the configured C<http> and
C<huggingface> collaborators.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Basename>, L<File::Spec>.

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::HTTP>,
L<AI::SaveTheModels::Role::Source>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

Remote catalog discovery and cross-source hash verification are unsupported for
arbitrary standalone URLs; pin explicit C<sha256> values in C<ai_config.yaml>.

=item *

Non-integer or missing C<Content-Length> / C<size> values normalize to
C<undef>.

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

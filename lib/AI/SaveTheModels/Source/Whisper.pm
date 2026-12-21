package AI::SaveTheModels::Source::Whisper;
# ABSTRACT: GGML Whisper model resolver (ggerganov/whisper.cpp & tinydiarize)

use v5.36;

# VERSION

use Moo;
use File::Spec;
use Types::Standard qw(InstanceOf);

use AI::SaveTheModels::Source::HuggingFace;
use AI::SaveTheModels::Security qw(safe_name uri_escape_path);

with 'AI::SaveTheModels::Role::Source';

has huggingface => (
    is      => 'ro',
    isa     => InstanceOf ['AI::SaveTheModels::Source::HuggingFace'],
    default => sub { AI::SaveTheModels::Source::HuggingFace->new },
);

=for architecture
Thin adapter over `AI::SaveTheModels::Source::HuggingFace` that maps short
whisper.cpp model tags (e.g. `large-v3-turbo`, `small.en-tdrz`) to the
canonical GGML filenames (`ggml-<tag>.bin`) hosted in `ggerganov/whisper.cpp`
(or `akashmjn/tinydiarize-whisper.cpp` when the tag matches `/tdrz/i`). All
size lookups, `lfs.oid` SHA256 resolution, and hash checks delegate directly
to the injected Hugging Face driver.

=cut

# Role::Source identifier accessor.
sub source_name ($self) { return 'whisper'; }

#-----------------------------------------------------------------------------
# Purpose : Map a short Whisper model tag to its Hugging Face repository slug
#           and canonical GGML binary filename.
# Args    : $self       - AI::SaveTheModels::Source::Whisper instance.
#           $model_name - Whisper tag (validated by safe_name).
# Returns : 2-element list: ( $repo_slug, $ggml_filename ).
# Throws  : Dies via safe_name on unsafe model tag characters.
#-----------------------------------------------------------------------------
sub whisper_repo_and_file ( $self, $model_name ) {
    my $mod = safe_name( $model_name, 'whisper model' );
    my $repo
      = ( $mod =~ /tdrz/i )
      ? 'akashmjn/tinydiarize-whisper.cpp'
      : 'ggerganov/whisper.cpp';
    return ( $repo, "ggml-$mod.bin" );
}

#-----------------------------------------------------------------------------
# Purpose : Resolve a Whisper model spec into a single download item with byte
#           size and SHA256 metadata from the upstream Hugging Face repo.
# Args    : $self       - AI::SaveTheModels::Source::Whisper instance.
#           $model_spec - Model spec object with ->id, ->model, and ->sha256.
#           %opts       - Optional named params: models_dir (default '.').
# Returns : HashRef with keys files, model_dir, default_file, mmproj, and aux.
# Throws  : Propagates safe_name or HuggingFace tree/HEAD errors.
#-----------------------------------------------------------------------------
sub resolve_files ( $self, $model_spec, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $id         = safe_name( $model_spec->id, 'model id' );
    my $m_dir      = File::Spec->catdir( $models_dir, $id );

    # Phase 1: Map tag to repo/filename and locate metadata in the HF tree.
    my ( $repo, $fname ) = $self->whisper_repo_and_file( $model_spec->model );
    my $files = $self->huggingface->list_files_recursive($repo);
    my ($hit) = grep { $_->{path} eq $fname } @$files;

    # Phase 2: Build download item, falling back to HEAD size and config sha256.
    my $url  = $self->huggingface->base_url . "/$repo/resolve/main/" . uri_escape_path($fname);
    my $dest = File::Spec->catfile( $m_dir, $fname );

    my $size = $hit ? $hit->{size}             : $self->huggingface->remote_url_size($url);
    my $sha  = $hit ? ( $hit->{sha256} // '' ) : ( $model_spec->sha256 // '' );

    return {
        files => [
            {   model_id => $id,
                source   => $self->source_name,
                repo     => $repo,
                rel_path => $fname,
                url      => $url,
                dest     => $dest,
                size     => $size,
                sha256   => $sha,
            }
        ],
        model_dir    => $m_dir,
        default_file => $dest,
        mmproj       => '',
        aux          => {},
    };
}

#-----------------------------------------------------------------------------
# Purpose : Stub Role::Source discovery method (Whisper resolves tags directly).
# Args    : $self - AI::SaveTheModels::Source::Whisper instance.
#           %opts - Ignored.
# Returns : Empty discovery result HashRef with explanatory warning.
# Throws  : Nothing directly.
#-----------------------------------------------------------------------------
sub discover ( $self, %opts ) {
    return {
        candidates => [],
        stats      =>
          { candidates => 0, known => 0, gated => 0, license => 0, regex => 0, total_bytes => 0 },
        warnings => ['Whisper source resolves known GGML weights directly by model tag'],
        queries  => [],
    };
}

#-----------------------------------------------------------------------------
# Purpose : Delegate SHA256 hash verification to the HuggingFace driver.
# Args    : $self            - AI::SaveTheModels::Source::Whisper instance.
#           $repo            - Repository slug.
#           $rel_path        - Repository-relative file path.
#           $expected_sha256 - Expected 64-hex SHA256 digest.
#           %opts            - Forwarded options (e.g. rev).
# Returns : Verification result HashRef from HuggingFace::verify_hash().
# Throws  : Propagates errors from HuggingFace::verify_hash().
#-----------------------------------------------------------------------------
sub verify_hash ( $self, $repo, $rel_path, $expected_sha256, %opts ) {
    return $self->huggingface->verify_hash( $repo, $rel_path, $expected_sha256, %opts );
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Source::Whisper - GGML Whisper model resolver (ggerganov/whisper.cpp & tinydiarize)

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Source::Whisper> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Source::Whisper;

    my $whisper = AI::SaveTheModels::Source::Whisper->new;

    my ( $repo, $fname ) = $whisper->whisper_repo_and_file('large-v3-turbo');
    # ('ggerganov/whisper.cpp', 'ggml-large-v3-turbo.bin')

    my $resolved = $whisper->resolve_files( $model_spec, models_dir => '/models' );

=head1 DESCRIPTION

C<AI::SaveTheModels::Source::Whisper> implements
L<AI::SaveTheModels::Role::Source> for pre-converted GGML Whisper speech
recognition weights. It maps short model tags (such as C<large-v3-turbo> or
C<small.en-tdrz>) to C<ggerganov/whisper.cpp> or
C<akashmjn/tinydiarize-whisper.cpp> without requiring C<bash> or a local
C<whisper.cpp> clone, delegating tree lookup, byte sizes, and C<lfs.oid>
SHA256 resolution to L<AI::SaveTheModels::Source::HuggingFace>.

=head1 ATTRIBUTES

=over 4

=item C<huggingface>

Read-only L<AI::SaveTheModels::Source::HuggingFace> driver used for tree
metadata, HTTP C<HEAD> fallback sizing, and hash verification. Defaults to a
new C<AI::SaveTheModels::Source::HuggingFace> instance.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $whisper->source_name >>

Returns C<'whisper'>.

=item C<< $whisper->whisper_repo_and_file( $model_name ) >>

Validates C<$model_name> via C<safe_name> and returns
C<( $repo, "ggml-$mod.bin" )>, routing tags matching C</tdrz/i> to
C<akashmjn/tinydiarize-whisper.cpp> and all others to C<ggerganov/whisper.cpp>.

=item C<< $whisper->resolve_files( $model_spec, %opts ) >>

Resolves C<< $model_spec->model >> to a single download entry under
C<< $opts{models_dir} // '.' >>, falling back to HTTP C<HEAD> for size and
C<< $model_spec->sha256 >> if the filename is absent from the cached tree.

=item C<< $whisper->discover( %opts ) >>

Returns an empty candidate list with an explanatory warning because Whisper
models are resolved directly by tag.

=item C<< $whisper->verify_hash( $repo, $rel_path, $expected_sha256, %opts ) >>

Delegates directly to L<AI::SaveTheModels::Source::HuggingFace/verify_hash>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Invalid ...>

Thrown by L<AI::SaveTheModels::Security/safe_name> when the model ID or Whisper
model tag contains unsafe characters or path separators.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Hugging Face API access
and C<HF_TOKEN> scoping are governed by the injected C<huggingface> driver.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Spec>.

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Role::Source>,
L<AI::SaveTheModels::Security>, L<AI::SaveTheModels::Source::HuggingFace>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

Only repositories hosted at C<ggerganov/whisper.cpp> and
C<akashmjn/tinydiarize-whisper.cpp> on the C<main> branch are mapped.

=item *

Catalog discovery is not implemented for this source.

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

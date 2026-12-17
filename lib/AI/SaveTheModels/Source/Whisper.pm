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

sub source_name ($self) { return 'whisper'; }

sub whisper_repo_and_file ( $self, $model_name ) {
    my $mod  = safe_name( $model_name, 'whisper model' );
    my $repo = ( $mod =~ /tdrz/i )
      ? 'akashmjn/tinydiarize-whisper.cpp'
      : 'ggerganov/whisper.cpp';
    return ( $repo, "ggml-$mod.bin" );
}

sub resolve_files ( $self, $model_spec, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $id         = safe_name( $model_spec->id, 'model id' );
    my $m_dir      = File::Spec->catdir( $models_dir, $id );

    my ( $repo, $fname ) = $self->whisper_repo_and_file( $model_spec->model );
    my $files = $self->huggingface->list_files_recursive($repo);
    my ($hit) = grep { $_->{path} eq $fname } @$files;

    my $url = $self->huggingface->base_url . "/$repo/resolve/main/" . uri_escape_path($fname);
    my $dest = File::Spec->catfile( $m_dir, $fname );

    my $size = $hit ? $hit->{size} : $self->huggingface->remote_url_size($url);
    my $sha  = $hit ? ( $hit->{sha256} // '' ) : ( $model_spec->sha256 // '' );

    return {
        files => [
            {
                model_id => $id,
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

sub discover ( $self, %opts ) {
    return {
        candidates => [],
        stats      => { candidates => 0, known => 0, gated => 0, license => 0, regex => 0, total_bytes => 0 },
        warnings   => ['Whisper source resolves known GGML weights directly by model tag'],
        queries    => [],
    };
}

sub verify_hash ( $self, $repo, $rel_path, $expected_sha256, %opts ) {
    return $self->huggingface->verify_hash( $repo, $rel_path, $expected_sha256, %opts );
}

=head1 NAME

AI::SaveTheModels::Source::Whisper - GGML Whisper model source driver

=head1 DESCRIPTION

Maps short Whisper model identifiers (such as C<large-v3-turbo> or
C<small.en-tdrz>) to upstream C<ggerganov/whisper.cpp> or
C<akashmjn/tinydiarize-whisper.cpp> GGML binaries with full byte-size and
SHA256 resolution without requiring C<bash> or a pre-cloned C<whisper.cpp>
repository.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

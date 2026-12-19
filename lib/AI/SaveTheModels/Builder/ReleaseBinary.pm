package AI::SaveTheModels::Builder::ReleaseBinary;
# ABSTRACT: HTTPS release binary downloader, SHA256 verifier, safe extractor, and archiver

use v5.36;

# VERSION

use Moo;
use Archive::Tar;
use File::Basename qw(basename);
use File::Copy qw(copy);
use File::Path qw(make_path);
use File::Spec;
use Path::Tiny qw(path);
use Types::Standard qw(ConsumerOf);

use AI::SaveTheModels::Builder::Command qw(record_engine_archive);
use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Platform qw(is_win);
use AI::SaveTheModels::Security qw(
  assert_https_url
  assert_not_symlink
  atomic_replace
  atomic_write_raw
  rel_to_local
);

with 'AI::SaveTheModels::Role::Builder';

has downloader => (
    is      => 'ro',
    isa     => ConsumerOf ['AI::SaveTheModels::Role::Downloader'],
    default => sub { AI::SaveTheModels::Downloader::HTTPTiny->new },
);

sub builder_name ($self) { return 'release_binary'; }

sub is_built ( $self, $spec, $base_dir ) {
    my $dir = File::Spec->catdir( $base_dir, $spec->id );
    return -f File::Spec->catfile( $dir, '.build_ok' ) ? 1 : 0;
}

sub _extract_tar_safely ( $tar_path, $dest_dir ) {
    my $tar = Archive::Tar->new;
    $tar->read($tar_path)
      or die "ERROR: Cannot read tar archive '$tar_path': " . Archive::Tar->error . "\n";

    for my $f ( $tar->get_files ) {
        my $name = $f->full_path;
        $name =~ s{\A\./}{};
        next unless length $name;
        die "ERROR: Refusing symlink entry '$name' in release archive.\n"
          if $f->is_symlink || $f->is_hardlink;
        next if $f->is_dir;

        my $out = rel_to_local( $dest_dir, $name );
        my $parent = path($out)->parent;
        $parent->mkpath;
        atomic_write_raw( $out, $f->get_content, mode => ( $f->mode & oct('0755') ) );
    }
    return 1;
}

sub install ( $self, $spec, $base_dir, %opts ) {
    my $id      = $spec->id;
    my $eng_dir = File::Spec->catdir( $base_dir, $id );

    return { ok => 1, skipped => 1, id => $id, build_dir => $eng_dir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    my $url = $spec->release_url
      or die "ERROR: Engine '$id' (release_binary) requires 'release_url'.\n";
    assert_https_url( $url, 'release_url' );

    my $archive_dir = $opts{archive_dir} // File::Spec->catdir( $base_dir, 'archives' );
    make_path($archive_dir) unless -d $archive_dir;
    make_path($eng_dir)     unless -d $eng_dir;

    ( my $clean_url = $url ) =~ s/\?.*\z//;
    my $fname  = basename($clean_url) || "$id-release.bin";
    my $staged = File::Spec->catfile( $archive_dir, "$id-$fname" );
    my $part   = "$staged.part";

    assert_not_symlink($staged);
    my $reuse_cached = 0;
    if ( -f $staged && length( $spec->sha256 ) == 64 ) {
        my $cached_sha = AI::SaveTheModels::Integrity::Ledger->sha256_file($staged);
        $reuse_cached = 1 if $cached_sha eq lc( $spec->sha256 );
    }

    if ( !$reuse_cached ) {
        my $dl_res = $self->downloader->download_file( $url, $part, resume => 1 );
        die "ERROR: Failed to download release binary for '$id': $dl_res->{error}\n"
          unless $dl_res->{ok};

        my $actual_sha = AI::SaveTheModels::Integrity::Ledger->sha256_file($part);
        if ( length( $spec->sha256 ) == 64 && lc( $spec->sha256 ) ne $actual_sha ) {
            unlink $part;
            die "ERROR: SHA256 mismatch for '$id' release binary "
              . "(got=$actual_sha expected=" . lc( $spec->sha256 ) . ")\n";
        }

        if ( !atomic_replace( $part, $staged ) ) {
            unlink $part;
            die "ERROR: Cannot finalize '$staged': $!\n";
        }
    }

    my $bin_dir = File::Spec->catdir( $eng_dir, 'bin' );
    make_path($bin_dir) unless -d $bin_dir;

    if ( $fname =~ /\.(?:tar\.gz|tgz|tar)\z/i ) {
        _extract_tar_safely( $staged, $bin_dir );
    }
    else {
        my $bin_name = $spec->binary || $id;
        my $dest_bin = File::Spec->catfile( $bin_dir, $bin_name );
        copy( $staged, $dest_bin ) or die "ERROR: Copy failed: $!\n";
        chmod oct('0755'), $dest_bin unless is_win();
    }

    my $archived = record_engine_archive(
        $archive_dir, $id, $staged,
        release_url => $url,
        kind        => 'release_binary',
    );

    atomic_write_raw( File::Spec->catfile( $eng_dir, '.build_ok' ), "ok\n" );
    return { ok => 1, skipped => 0, id => $id, build_dir => $eng_dir, archived => $archived };
}

sub archive ( $self, $spec, $base_dir, %opts ) {
    my $archive_dir = $opts{archive_dir} // File::Spec->catdir( $base_dir, 'archives' );
    my $manifest    = File::Spec->catfile( $archive_dir, 'engines_manifest.json' );
    return -f $manifest ? { manifest => $manifest } : undef;
}

=head1 NAME

AI::SaveTheModels::Builder::ReleaseBinary - Prebuilt HTTPS release binary installer and archiver

=head1 DESCRIPTION

Downloads prebuilt engine binaries or tarballs over HTTPS, verifies SHA256
digests, extracts tarballs safely without path traversal or symlink following,
archives the verified artifact with its checksum, and writes a C<.build_ok>
stamp.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

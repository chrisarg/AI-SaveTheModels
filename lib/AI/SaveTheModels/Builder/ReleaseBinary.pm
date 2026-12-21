package AI::SaveTheModels::Builder::ReleaseBinary;
# ABSTRACT: HTTPS release binary downloader, SHA256 verifier, safe extractor, and archiver

use v5.36;

# VERSION

use Moo;
use Archive::Tar;
use File::Basename qw(basename);
use File::Path qw(make_path);
use File::Spec;
use File::Temp qw(tempfile);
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
  safe_filename
  sanitize_print
  sysopen_nosymlink_ro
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

my $MAX_TAR_FILES       = 10_000;
my $MAX_TAR_ENTRY_BYTES = 1 * 1024 * 1024 * 1024;
my $MAX_TAR_TOTAL_BYTES = 4 * 1024 * 1024 * 1024;

sub _extract_tar_safely ( $tar_path, $dest_dir, %opts ) {
    my $max_files = $opts{max_files}       // $MAX_TAR_FILES;
    my $max_entry = $opts{max_entry_bytes} // $MAX_TAR_ENTRY_BYTES;
    my $max_total = $opts{max_total_bytes} // $MAX_TAR_TOTAL_BYTES;

    # Security invariant (SEC-08): Stream tar entries via Archive::Tar->iter with bounded
    # file-count and byte quotas and reject non-regular link/device/FIFO/socket entries.
    my $next = Archive::Tar->iter( $tar_path, 1, { md5 => 0 } )
      or die "ERROR: Cannot read tar archive '$tar_path': " . Archive::Tar->error . "\n";

    my ( $count, $total_bytes ) = ( 0, 0 );
    while ( my $f = $next->() ) {
        my $name = $f->full_path // '';
        $name =~ s{\A\./}{};
        next unless length $name;
        die "ERROR: Refusing link or special device entry '"
          . sanitize_print($name)
          . "' in release archive.\n"
          if $f->is_symlink
          || $f->is_hardlink
          || $f->is_fifo
          || $f->is_chardev
          || $f->is_blockdev
          || $f->is_socket;
        next if $f->is_dir;
        next unless $f->is_file;

        die "ERROR: Release archive exceeds maximum entry count ($max_files).\n"
          if ++$count > $max_files;
        my $sz = $f->size // 0;
        die "ERROR: Archive entry '"
          . sanitize_print($name)
          . "' exceeds size limit ($sz > $max_entry).\n"
          if $sz > $max_entry;
        $total_bytes += $sz;
        die "ERROR: Release archive exceeds total extracted size limit ($total_bytes > $max_total).\n"
          if $total_bytes > $max_total;

        my $out    = rel_to_local( $dest_dir, $name );
        my $parent = path($out)->parent;
        $parent->mkpath;
        my $data = $f->get_content;
        die "ERROR: Archive entry '"
          . sanitize_print($name)
          . "' content exceeds size limit.\n"
          if length($data) > $max_entry;
        atomic_write_raw( $out, $data, mode => ( ( $f->mode // oct('0644') ) & oct('0755') ) );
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

    # Security invariant (SEC-01): Require a pinned 64-hex sha256 digest for release_binary
    # supply-chain verification unless explicitly overridden via allow_unverified / --no-verify.
    if ( length( $spec->sha256 ) != 64 && !$opts{allow_unverified} ) {
        die "ERROR: Engine '$id' (release_binary) requires a 64-hex 'sha256' digest in "
          . "ai_config.yaml for supply-chain verification (pass --no-verify to override).\n";
    }

    my $archive_dir = $opts{archive_dir} // File::Spec->catdir( $base_dir, 'archives' );
    make_path($archive_dir) unless -d $archive_dir;
    make_path($eng_dir)     unless -d $eng_dir;

    # Security invariant (SEC-01): Strip both ?query and #fragment, validate filename,
    # and enforce root containment for staged release archives.
    ( my $clean_url = $url ) =~ s/[?#].*\z//;
    my $raw_fname = basename($clean_url);
    my $fname =
      ( defined $raw_fname && length $raw_fname )
      ? safe_filename( $raw_fname, 'release archive filename' )
      : "$id-release.bin";
    my $staged = rel_to_local( $archive_dir, "$id-$fname" );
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
        _extract_tar_safely( $staged, $bin_dir, %opts );
    }
    else {
        # Security invariant (SEC-01): Validate binary leaf name, contain within bin_dir,
        # copy without following symlinks, apply fchmod 0755, and install atomically.
        my $bin_name = safe_filename( $spec->binary || $id, 'release binary name' );
        my $dest_bin = rel_to_local( $bin_dir, $bin_name );
        assert_not_symlink($dest_bin);

        my $in_fh = sysopen_nosymlink_ro($staged);
        my ( $out_fh, $tmp_bin ) = tempfile( '.bin.tmp.XXXXXXXX', DIR => $bin_dir, UNLINK => 0 );
        binmode( $out_fh, ':raw' );
        chmod oct('0755'), $out_fh unless is_win();

        my $buf;
        my $copy_ok = 1;
        while ( my $n = read( $in_fh, $buf, 65_536 ) ) {
            if ( !print {$out_fh} $buf ) {
                $copy_ok = 0;
                last;
            }
        }
        close $in_fh;
        my $closed = close $out_fh;
        if ( !$copy_ok || !$closed || !atomic_replace( $tmp_bin, $dest_bin ) ) {
            unlink $tmp_bin;
            die "ERROR: Cannot install '$dest_bin': $!\n";
        }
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

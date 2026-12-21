package AI::SaveTheModels::Builder::ReleaseBinary;
# ABSTRACT: HTTPS release binary downloader, SHA256 verifier, safe extractor, and archiver

use v5.36;

# VERSION

use Moo;
use Archive::Tar;
use File::Basename qw(basename);
use File::Path     qw(make_path);
use File::Spec;
use File::Temp      qw(tempfile);
use Path::Tiny      qw(path);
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

=for security
Supply-chain and extraction defenses are enforced across both download and
install phases: `install` requires a pinned 64-hex `sha256` digest by default
(bypassed only via `allow_unverified => 1` / `--no-verify`), strips both
`?query` and `#fragment` from `release_url`, validates archive and binary leaf
names via `safe_filename`, contains all paths strictly via `rel_to_local`, and
copies non-tarball binaries using `sysopen_nosymlink_ro` (`O_NOFOLLOW`) plus
`chmod 0755` on the open descriptor before atomic replacement (`SEC-01`).
`_extract_tar_safely` streams archives via `Archive::Tar->iter` with default
quotas of 10,000 files, 1 GiB per entry, and 4 GiB total extracted bytes while
rejecting symlinks, hardlinks, FIFOs, character/block devices, and sockets
(`SEC-08`).

=cut

# Role::Builder canonical identifier accessor.
sub builder_name ($self) { return 'release_binary'; }

#-----------------------------------------------------------------------------
# Purpose : Check whether the release binary installation stamp exists.
# Args    : $self     - AI::SaveTheModels::Builder::ReleaseBinary instance.
#           $spec     - Engine specification object providing `id`.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if `.build_ok` exists, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_built ( $self, $spec, $base_dir ) {
    my $dir = File::Spec->catdir( $base_dir, $spec->id );
    return -f File::Spec->catfile( $dir, '.build_ok' ) ? 1 : 0;
}

# Default archive extraction quotas (SEC-08).
my $MAX_TAR_FILES       = 10_000;
my $MAX_TAR_ENTRY_BYTES = 1 * 1024 * 1024 * 1024;
my $MAX_TAR_TOTAL_BYTES = 4 * 1024 * 1024 * 1024;

#-----------------------------------------------------------------------------
# Purpose : Safely stream-extract a tar/tar.gz archive into `$dest_dir` with
#           bounded entry/byte quotas, path containment, and special-file refusal.
# Args    : $tar_path - Path to the verified tar/tar.gz archive.
#           $dest_dir - Destination directory root for extracted files.
#           %opts     - Optional quota overrides:
#                       max_files       => Int (default 10_000)
#                       max_entry_bytes => Int (default 1 GiB)
#                       max_total_bytes => Int (default 4 GiB)
# Returns : 1 on success.
# Throws  : Dies if archive cannot be opened, contains link/device/FIFO/socket
#           entries, exceeds file/byte quotas, or attempts path traversal.
#-----------------------------------------------------------------------------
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
        die
          "ERROR: Release archive exceeds total extracted size limit ($total_bytes > $max_total).\n"
          if $total_bytes > $max_total;

        my $out    = rel_to_local( $dest_dir, $name );
        my $parent = path($out)->parent;
        $parent->mkpath;
        my $data = $f->get_content;
        die "ERROR: Archive entry '" . sanitize_print($name) . "' content exceeds size limit.\n"
          if length($data) > $max_entry;
        atomic_write_raw( $out, $data, mode => ( ( $f->mode // oct('0644') ) & oct('0755') ) )
          ;    # Preserve exec bits only
    }
    return 1;
}

#-----------------------------------------------------------------------------
# Purpose : Download a prebuilt release binary or tarball over HTTPS, verify
#           its SHA256 digest, install it safely under `<base_dir>/<id>/bin`,
#           archive metadata, and write `.build_ok`.
# Args    : $self     - AI::SaveTheModels::Builder::ReleaseBinary instance.
#           $spec     - Engine specification object (`id`, `release_url`,
#                       `sha256`, `binary`).
#           $base_dir - Managed engine base directory.
#           %opts     - Optional named arguments (`resume`, `allow_unverified`,
#                       `archive_dir`, and `_extract_tar_safely` quota overrides).
# Returns : HashRef with keys `ok`, `skipped`, `id`, `build_dir`, and `archived`
#           (when not skipped).
# Throws  : Dies on missing/non-HTTPS URL, missing sha256 without
#           `allow_unverified`, download failure, SHA256 mismatch, unsafe archive
#           entries/quotas, or atomic install failure.
#-----------------------------------------------------------------------------
sub install ( $self, $spec, $base_dir, %opts ) {
    my $id      = $spec->id;
    my $eng_dir = File::Spec->catdir( $base_dir, $id );

    # Phase 1: Honor --resume stamp and enforce HTTPS + pinned sha256 requirement.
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

    # Phase 2: Derive safe staging filename strictly contained inside archive_dir.
    # Security invariant (SEC-01): Strip both ?query and #fragment, validate filename,
    # and enforce root containment for staged release archives.
    ( my $clean_url = $url ) =~ s/[?#].*\z//;
    my $raw_fname = basename($clean_url);
    my $fname
      = ( defined $raw_fname && length $raw_fname )
      ? safe_filename( $raw_fname, 'release archive filename' )
      : "$id-release.bin";
    my $staged = rel_to_local( $archive_dir, "$id-$fname" );
    my $part   = "$staged.part";

    # Phase 3: Reuse verified cached archive or download and verify SHA256.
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
              . "(got=$actual_sha expected="
              . lc( $spec->sha256 ) . ")\n";
        }

        if ( !atomic_replace( $part, $staged ) ) {
            unlink $part;
            die "ERROR: Cannot finalize '$staged': $!\n";
        }
    }

    # Phase 4: Extract tarball safely or copy standalone binary atomically.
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
        chmod oct('0755'), $out_fh unless is_win();    # fchmod on open fd avoids path race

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

    # Phase 5: Record archive metadata and write completion stamp.
    my $archived = record_engine_archive(
        $archive_dir, $id, $staged,
        release_url => $url,
        kind        => 'release_binary',
    );

    atomic_write_raw( File::Spec->catfile( $eng_dir, '.build_ok' ), "ok\n" );
    return { ok => 1, skipped => 0, id => $id, build_dir => $eng_dir, archived => $archived };
}

#-----------------------------------------------------------------------------
# Purpose : Return a pointer to `engines_manifest.json` if present (archival
#           occurs automatically during `install`).
# Args    : $self     - AI::SaveTheModels::Builder::ReleaseBinary instance.
#           $spec     - Engine specification object (unused).
#           $base_dir - Managed engine base directory.
#           %opts     - Optional `archive_dir` override.
# Returns : HashRef `{ manifest => $path }` if manifest exists, else undef.
# Throws  : None.
#-----------------------------------------------------------------------------
sub archive ( $self, $spec, $base_dir, %opts ) {
    my $archive_dir = $opts{archive_dir} // File::Spec->catdir( $base_dir, 'archives' );
    my $manifest    = File::Spec->catfile( $archive_dir, 'engines_manifest.json' );
    return -f $manifest ? { manifest => $manifest } : undef;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Builder::ReleaseBinary - Prebuilt HTTPS release binary installer and archiver

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Builder::ReleaseBinary>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Builder::ReleaseBinary;

    my $builder = AI::SaveTheModels::Builder::ReleaseBinary->new;
    my $res     = $builder->install(
        $engine_spec,
        $engines_dir,
        resume => 1,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Builder::ReleaseBinary> implements
L<AI::SaveTheModels::Role::Builder> for prebuilt engine binaries and tarballs
distributed over HTTPS.

Supply-chain and extraction hardening includes:

=over 4

=item *

B<Pinned SHA256 required by default (C<SEC-01>)> — Engines using
C<release_binary> must supply a 64-hex C<sha256> digest in C<ai_config.yaml>
unless overridden with C<< allow_unverified => 1 >> (CLI C<--no-verify>).

=item *

B<URL sanitization and containment (C<SEC-01>)> — Both C<?query> and
C<#fragment> suffixes are stripped from C<release_url>, archive and binary leaf
names are validated with L<AI::SaveTheModels::Security/safe_filename>, and all
output paths are contained via L<AI::SaveTheModels::Security/rel_to_local>.
Non-tarball binaries are copied using C<O_NOFOLLOW>
(C<sysopen_nosymlink_ro>), chmodded to C<0755> on the open descriptor, and
installed via C<atomic_replace>.

=item *

B<Bounded streaming tarball extraction (C<SEC-08>)> — Archives matching
C<.tar.gz>, C<.tgz>, or C<.tar> are streamed through
C<< Archive::Tar->iter >> with default limits of C<10,000> files, C<1 GiB> per
entry, and C<4 GiB> total extracted size. Symlinks, hardlinks, FIFOs,
character/block devices, and sockets are rejected immediately.

=back

=head1 ATTRIBUTES

=over 4

=item C<downloader>

Read-only transport object consuming L<AI::SaveTheModels::Role::Downloader>.
Defaults to C<< AI::SaveTheModels::Downloader::HTTPTiny->new >>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $builder->builder_name >>

Returns C<'release_binary'>.

=item C<< $builder->is_built( $spec, $base_dir ) >>

Returns C<1> if C<E<lt>base_dirE<gt>/E<lt>idE<gt>/.build_ok> exists, C<0>
otherwise.

=item C<< $builder->install( $spec, $base_dir, %opts ) >>

Validates C<release_url> and required C<sha256> (unless
C<< allow_unverified => 1 >>), reuses a matching cached archive or downloads
into C<.part> and verifies SHA256, extracts tarballs (honoring optional
C<max_files>, C<max_entry_bytes>, and C<max_total_bytes>) or installs single
binaries atomically, updates C<engines_manifest.json>, and writes
C<.build_ok>. Returns a hashref with C<ok>, C<skipped>, C<id>, C<build_dir>,
and (when installed) C<archived>.

=item C<< $builder->archive( $spec, $base_dir, %opts ) >>

Returns C<< { manifest => $manifest } >> if C<engines_manifest.json> exists in
C<archive_dir>, otherwise C<undef>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Engine 'E<lt>idE<gt>' (release_binary) requires a 64-hex 'sha256' digest in ai_config.yaml for supply-chain verification (pass --no-verify to override).>

Thrown when C<sha256> is missing or not 64 hex characters and
C<allow_unverified> is false (C<SEC-01>).

=item C<ERROR: SHA256 mismatch for 'E<lt>idE<gt>' release binary (got=... expected=...)>

Thrown after download when the computed digest does not match C<< $spec->sha256 >>;
the staged C<.part> file is unlinked.

=item C<ERROR: Refusing link or special device entry 'E<lt>nameE<gt>' in release archive.>

Thrown during tar extraction when an entry is a symlink, hardlink, FIFO,
character device, block device, or socket (C<SEC-08>).

=item C<ERROR: Release archive exceeds maximum entry count (E<lt>nE<gt>).>

Thrown when a tarball contains more than C<max_files> entries (default
C<10_000>, C<SEC-08>).

=item C<ERROR: Archive entry 'E<lt>nameE<gt>' exceeds size limit (...)> / C<ERROR: Release archive exceeds total extracted size limit (...)>

Thrown when a single entry exceeds C<max_entry_bytes> (default 1 GiB) or
cumulative extracted bytes exceed C<max_total_bytes> (default 4 GiB, C<SEC-08>).

=item C<ERROR: Failed to download release binary for 'E<lt>idE<gt>': ...>

Thrown when the configured downloader returns a failure result.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads no environment variables directly. Download proxy, TLS, and retry
behavior is delegated to the configured C<downloader> attribute.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Archive::Tar>, L<File::Basename>, L<File::Path>,
L<File::Spec>, L<File::Temp>.

=item *

CPAN modules: L<Moo>, L<Path::Tiny>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Builder::Command>,
L<AI::SaveTheModels::Downloader::HTTPTiny>,
L<AI::SaveTheModels::Integrity::Ledger>, L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Role::Builder>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. Only tarballs (C<.tar.gz>, C<.tgz>, C<.tar>) and standalone
single-file binaries are supported; C<.zip> archives are not extracted.

=head1 BUGS AND LIMITATIONS

None known.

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

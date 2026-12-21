package AI::SaveTheModels::Integrity::Manifest;
# ABSTRACT: Air-gapped JSON weight manifests with optional CryptX Ed25519 signing

use v5.36;

# VERSION

use Moo;
use Crypt::PK::Ed25519;
use File::Find qw(find);
use File::Spec;
use JSON::MaybeXS ();
use MIME::Base64  qw(decode_base64 encode_base64);
use Path::Tiny    qw(path);
use POSIX         qw(strftime);

use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Security qw(
  assert_not_symlink
  atomic_write_raw
  file_size_nosymlink
  sanitize_print
  sysopen_nosymlink_ro
);

=for security
Manifest integrity defends against both tampering and TOCTOU races: all reads
use `O_NOFOLLOW` via `_slurp_nosymlink`, and `load_and_verify_manifest` reads
the manifest file exactly once into memory, verifies the detached Ed25519
signature over that exact byte buffer, and only then decodes JSON from the
same buffer. Key and signature loaders explicitly refuse symlinks and disable
recursive file lookup (`$allow_file = 0`) after reading bytes from disk so
crafted file contents cannot redirect loading to another path. Manifest exports
use canonical UTF-8 pretty JSON so signatures remain deterministic across runs.

=cut

#-----------------------------------------------------------------------------
# Purpose : Read an entire regular non-symlink file into memory safely.
# Args    : $file_path - Path to read via O_NOFOLLOW.
# Returns : Raw byte string contents (empty string on empty file).
# Throws  : Dies via sysopen_nosymlink_ro on symlinks or open errors.
#-----------------------------------------------------------------------------
sub _slurp_nosymlink ($file_path) {
    my $fh = sysopen_nosymlink_ro($file_path);
    local $/;    # Slurp full file contents in one read
    my $raw = <$fh>;
    close $fh;
    return $raw // '';
}

# Build a deterministic UTF-8 canonical pretty JSON codec for manifests.
sub _json_codec () {
    return JSON::MaybeXS->new( utf8 => 1, canonical => 1, pretty => 1 );
}

#-----------------------------------------------------------------------------
# Purpose : Generate a new Ed25519 signing keypair in PEM, base64, and hex.
# Args    : $class - Package name.
# Returns : HashRef with keys private_pem, public_pem, public_b64, public_hex.
# Throws  : Propagates cryptographic errors from Crypt::PK::Ed25519.
#-----------------------------------------------------------------------------
sub generate_keypair ($class) {
    my $kp = Crypt::PK::Ed25519->new->generate_key;
    return {
        private_pem => $kp->export_key_pem('private'),
        public_pem  => $kp->export_key_pem('public'),
        public_b64  => encode_base64( $kp->export_key_raw('public'), '' ),
        public_hex  => unpack( 'H*', $kp->export_key_raw('public') ),
    };
}

#-----------------------------------------------------------------------------
# Purpose : Load an Ed25519 private or public key from PEM, file, raw, hex, or
#           base64 input while refusing symlink key files.
# Args    : $key_input  - Key material or filesystem path.
#           $kind       - 'public' or 'private'.
#           $allow_file - Bool (default 1); disabled on recursive calls.
# Returns : Crypt::PK::Ed25519 key object.
# Throws  : Dies on missing key, symlink path, invalid key length, or parse
#           errors from Crypt::PK::Ed25519.
#-----------------------------------------------------------------------------
sub _load_key ( $key_input, $kind, $allow_file = 1 ) {
    die "ERROR: Missing Ed25519 $kind key.\n"
      unless defined $key_input && length $key_input;

    my $pk = Crypt::PK::Ed25519->new;
    if ( $key_input =~ /-----BEGIN / ) {
        my $pem = $key_input;
        $pk->import_key( \$pem );
        return $pk;
    }

    # Security invariant (SEC-12): Refuse symlink key files explicitly and disable
    # recursive file lookup when parsing key bytes loaded from disk.
    if ( $allow_file && $key_input !~ /[\x00\r\n]/ ) {
        if ( -l $key_input ) {
            die "ERROR: Refusing symlink Ed25519 $kind key file '"
              . sanitize_print($key_input) . "'\n";
        }
        if ( -f $key_input ) {
            my $content = _slurp_nosymlink($key_input);
            return _load_key( $content, $kind, 0 );
        }
    }

    my $clean = $key_input;
    $clean =~ s/\s+//g;

    if ( length($key_input) == 32 && $key_input =~ /[^\x20-\x7e]/ ) {
        $pk->import_key_raw( $key_input, $kind );
        return $pk;
    }
    if ( $clean =~ /\A[0-9a-fA-F]{64}\z/ ) {
        $pk->import_key_raw( pack( 'H*', $clean ), $kind );
        return $pk;
    }

    my $raw = decode_base64($clean);
    die "ERROR: Invalid Ed25519 $kind key length (" . length($raw) . " bytes).\n"
      unless length($raw) == 32;
    $pk->import_key_raw( $raw, $kind );
    return $pk;
}

#-----------------------------------------------------------------------------
# Purpose : Decode a 64-byte Ed25519 signature from file, raw, hex, or base64.
# Args    : $sig_input  - Signature bytes/string or detached .sig file path.
#           $allow_file - Bool (default 1); disabled on recursive calls.
# Returns : Raw 64-byte binary Ed25519 signature string.
# Throws  : Dies on empty signature, symlink path, or invalid byte length.
#-----------------------------------------------------------------------------
sub _decode_sig ( $sig_input, $allow_file = 1 ) {
    die "ERROR: Empty Ed25519 signature.\n"
      unless defined $sig_input && length $sig_input;

    # Security invariant (SEC-12): Refuse symlink signature files explicitly and read atomically.
    if ( $allow_file && $sig_input !~ /[\x00\r\n]/ ) {
        if ( -l $sig_input ) {
            die "ERROR: Refusing symlink Ed25519 signature file '"
              . sanitize_print($sig_input) . "'\n";
        }
        if ( -f $sig_input ) {
            return _decode_sig( _slurp_nosymlink($sig_input), 0 );
        }
    }

    return $sig_input if length($sig_input) == 64 && $sig_input =~ /[^\x20-\x7e]/;
    my $clean = $sig_input;
    $clean =~ s/\s+//g;
    return pack( 'H*', $clean ) if $clean =~ /\A[0-9a-fA-F]{128}\z/;

    my $raw = decode_base64($clean);
    die "ERROR: Invalid Ed25519 signature length (" . length($raw) . " bytes).\n"
      unless length($raw) == 64;
    return $raw;
}

#-----------------------------------------------------------------------------
# Purpose : Walk models_dir and write a canonical JSON weight manifest with
#           optional detached Ed25519 signature.
# Args    : $class      - Package name.
#           $models_dir - Root directory to scan (symlinks/dotfiles pruned).
#           $out_path   - Destination JSON manifest file path.
#           %opts       - Optional named arguments:
#                         metadata   => HashRef keyed by rel_path
#                         ledger     => Integrity::Ledger instance
#                         use_ledger => Bool; reuse valid cached SHA256
#                         sign_key   => Ed25519 private key to sign manifest
#                         sig_path   => Override detached .sig output path
# Returns : Decoded manifest HashRef written to $out_path.
# Throws  : Dies on missing/unresolvable models_dir, hashing errors, atomic
#           write failures, or signing errors.
#-----------------------------------------------------------------------------
sub export_dir ( $class, $models_dir, $out_path, %opts ) {
    # Phase 1: Validate and canonicalize root directory.
    die "ERROR: Models directory '$models_dir' does not exist.\n"
      unless defined $models_dir && -d $models_dir;

    my $abs_base = eval { path($models_dir)->realpath };
    die "ERROR: Cannot resolve realpath of models directory '$models_dir'.\n"
      unless defined $abs_base && $abs_base->is_dir;

    my $metadata_by_rel = $opts{metadata} // {};
    my $ledger          = $opts{ledger};
    my $use_ledger      = $opts{use_ledger} ? 1 : 0;

    my @records;

    # Phase 2: Traverse regular non-symlink model files and compute SHA256s.
    find(
        {   no_chdir => 1,
            wanted   => sub {
                my $full = $File::Find::name;
                return if $full eq "$abs_base";
                if ( -l $full ) {
                    $File::Find::prune = 1;    # Never recurse through symlinks
                    return;
                }
                my $base_name = path($full)->basename;
                if ( $base_name =~ /\A\./ ) {
                    $File::Find::prune = 1 if -d $full;
                    return;
                }
                return unless -f $full;
                return if $base_name =~ /\.part\z/i;

                my $rel = path($full)->relative($abs_base)->stringify;
                $rel =~ s{\\}{/}g;
                my ($model_id) = split m{/}, $rel, 2;
                $model_id //= '';

                my $size = file_size_nosymlink($full);
                my $sha;
                if ( $use_ledger && $ledger ) {
                    my $rec = $ledger->get_entry($full);
                    if (   ref($rec) eq 'HASH'
                        && defined $rec->{sha256}
                        && $ledger->is_cached_verified( $full, $rec->{sha256} ) )
                    {
                        $sha = lc( $rec->{sha256} );
                    }
                }
                $sha //= AI::SaveTheModels::Integrity::Ledger->sha256_file($full);

                my $meta = $metadata_by_rel->{$rel} // {};
                push @records, {
                    rel_path => $rel,
                    model_id => $meta->{model_id} // $model_id,
                    size     => $size + 0,                        # Force numeric JSON value
                    sha256   => $sha,
                    source   => $meta->{source} // 'local',
                    repo     => $meta->{repo}   // '',
                };
            },
        },
        "$abs_base"
    );

    # Phase 3: Sort deterministically, write JSON atomically, and optionally sign.
    @records = sort { $a->{rel_path} cmp $b->{rel_path} } @records;

    my $manifest = {
        manifest_version => 1,
        generated_at     => strftime( '%Y-%m-%dT%H:%M:%SZ', gmtime() ),
        file_count       => scalar(@records),
        files            => \@records,
    };

    my $json = _json_codec()->encode($manifest);
    atomic_write_raw( $out_path, $json );

    if ( defined $opts{sign_key} && length $opts{sign_key} ) {
        $class->sign_manifest( $out_path, $opts{sign_key}, sig_path => $opts{sig_path} );
    }

    return $manifest;
}

#-----------------------------------------------------------------------------
# Purpose : Sign a manifest file with an Ed25519 private key (detached .sig).
# Args    : $class         - Package name.
#           $manifest_path - Path to existing non-symlink manifest JSON file.
#           $private_key   - Ed25519 private key material or path.
#           %opts          - Optional sig_path override (default <path>.sig).
# Returns : Path of the written detached base64 signature file.
# Throws  : Dies on symlink paths, invalid key, or write errors.
#-----------------------------------------------------------------------------
sub sign_manifest ( $class, $manifest_path, $private_key, %opts ) {
    assert_not_symlink($manifest_path);
    my $payload  = _slurp_nosymlink($manifest_path);
    my $pk       = _load_key( $private_key, 'private', 1 );
    my $sig_raw  = $pk->sign_message($payload);
    my $sig_b64  = encode_base64( $sig_raw, '' ) . "\n";
    my $sig_path = $opts{sig_path} // "$manifest_path.sig";
    atomic_write_raw( $sig_path, $sig_b64 );
    return $sig_path;
}

#-----------------------------------------------------------------------------
# Purpose : Verify a manifest file's detached Ed25519 signature.
# Args    : $class         - Package name.
#           $manifest_path - Path to existing non-symlink manifest JSON file.
#           $public_key    - Ed25519 public key material or path.
#           %opts          - Optional sig_path or inline signature override.
# Returns : 1 if signature is valid, 0 otherwise.
# Throws  : Dies on symlink paths, missing/invalid key or signature, or I/O
#           errors.
#-----------------------------------------------------------------------------
sub verify_manifest_signature ( $class, $manifest_path, $public_key, %opts ) {
    assert_not_symlink($manifest_path);
    my $sig_path = $opts{sig_path} // "$manifest_path.sig";
    assert_not_symlink($sig_path) if !ref($sig_path) && -l $sig_path;

    my $payload = _slurp_nosymlink($manifest_path);
    my $pk      = _load_key( $public_key, 'public', 1 );
    my $sig_raw = _decode_sig( $opts{signature} // $sig_path, 1 );
    return $pk->verify_message( $sig_raw, $payload ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Validate decoded manifest structure and coerce ASCII file sizes.
# Args    : $data          - Decoded JSON structure.
#           $manifest_path - Path used in error diagnostics.
# Returns : Validated manifest HashRef (with numeric size fields).
# Throws  : Dies on malformed top-level structure, missing rel_path, or
#           non-ASCII/non-integer/negative size values.
#-----------------------------------------------------------------------------
sub _validate_manifest_data ( $data, $manifest_path ) {
    die "ERROR: Invalid manifest format in '$manifest_path'.\n"
      unless ref($data) eq 'HASH' && ref( $data->{files} ) eq 'ARRAY';
    for my $f ( @{ $data->{files} } ) {
        die "ERROR: Invalid manifest file record in '$manifest_path'.\n"
          unless ref($f) eq 'HASH'
          && defined( $f->{rel_path} )
          && !ref( $f->{rel_path} )
          && length( $f->{rel_path} );
       # Security invariant (SEC-16): Require manifest file sizes to be non-negative ASCII integers.
        if ( exists $f->{size} && defined $f->{size} ) {
            die "ERROR: Invalid file size in manifest '$manifest_path' for '"
              . sanitize_print( $f->{rel_path} ) . "'.\n"
              if ref( $f->{size} ) || $f->{size} !~ /\A[0-9]+\z/;
            $f->{size} = $f->{size} + 0;
        }
    }
    return $data;
}

#-----------------------------------------------------------------------------
# Purpose : Atomically read, optionally verify Ed25519 signature, decode JSON,
#           and validate a manifest from a single in-memory buffer.
# Args    : $class         - Package name.
#           $manifest_path - Path to existing non-symlink manifest JSON file.
#           %opts          - Optional public_key, sig_path, and signature.
# Returns : Validated manifest HashRef.
# Throws  : Dies on missing/symlink manifest or signature/key, failed Ed25519
#           verification, JSON syntax error, or invalid schema.
#-----------------------------------------------------------------------------
sub load_and_verify_manifest ( $class, $manifest_path, %opts ) {
    assert_not_symlink($manifest_path);
    die "ERROR: Manifest file '$manifest_path' does not exist.\n"
      unless defined $manifest_path && -f $manifest_path;

    # Security invariant (SEC-12): Read manifest bytes once via O_NOFOLLOW, verify the
    # Ed25519 signature over the exact in-memory buffer, then decode JSON from that buffer.
    my $raw = _slurp_nosymlink($manifest_path);

    if ( defined $opts{public_key} && length $opts{public_key} ) {
        my $sig_path = $opts{sig_path} // "$manifest_path.sig";
        assert_not_symlink($sig_path) if !ref($sig_path) && -l $sig_path;
        my $pk      = _load_key( $opts{public_key}, 'public', 1 );
        my $sig_raw = _decode_sig( $opts{signature} // $sig_path, 1 );
        die "ERROR: Offline manifest Ed25519 signature verification FAILED!\n"
          unless $pk->verify_message( $sig_raw, $raw );
    }

    my $data = _json_codec()->decode($raw);
    return _validate_manifest_data( $data, $manifest_path );
}

# Convenience wrapper loading a manifest without signature verification.
sub load_manifest ( $class, $manifest_path ) {
    return $class->load_and_verify_manifest($manifest_path);
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Integrity::Manifest - Air-gapped weight manifests with Ed25519 signatures

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Integrity::Manifest>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Integrity::Manifest;

    my $kp = AI::SaveTheModels::Integrity::Manifest->generate_keypair;

    my $manifest = AI::SaveTheModels::Integrity::Manifest->export_dir(
        '/var/lib/models',
        '/var/lib/models/manifest.json',
        sign_key => $kp->{private_pem},
    );

    my $loaded = AI::SaveTheModels::Integrity::Manifest->load_and_verify_manifest(
        '/var/lib/models/manifest.json',
        public_key => $kp->{public_b64},
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Integrity::Manifest> exports deterministic canonical JSON
archival manifests (relative paths, byte sizes, SHA256 digests, and source
provenance) for air-gapped verification, with optional L<Crypt::PK::Ed25519>
detached signature generation and verification.

All manifest, key, and signature file reads refuse symbolic links and read
via C<O_NOFOLLOW>. Signature verification in C<load_and_verify_manifest> runs
against the exact in-memory buffer later passed to the JSON decoder, closing
multi-read TOCTOU races.

=head1 ATTRIBUTES

None. All public operations are stateless class methods.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< AI::SaveTheModels::Integrity::Manifest->generate_keypair >>

Generates a new Ed25519 keypair and returns a hashref with C<private_pem>,
C<public_pem>, C<public_b64>, and C<public_hex>.

=item C<< AI::SaveTheModels::Integrity::Manifest->export_dir( $models_dir, $out_path, %opts ) >>

Walks C<$models_dir> (pruning symlinks, dotfiles/dotdirs, and C<*.part>
files), computes SHA256 digests (optionally reusing valid entries when
C<use_ledger> and C<ledger> are passed), writes canonical JSON atomically to
C<$out_path>, and signs it if C<sign_key> is supplied. Returns the manifest
hashref.

=item C<< AI::SaveTheModels::Integrity::Manifest->sign_manifest( $manifest_path, $private_key, %opts ) >>

Signs C<$manifest_path> with C<$private_key> (PEM, file path, raw 32 bytes,
hex, or base64) and atomically writes the base64 detached signature to
C<sig_path> (default C<"$manifest_path.sig">). Returns the signature path.

=item C<< AI::SaveTheModels::Integrity::Manifest->verify_manifest_signature( $manifest_path, $public_key, %opts ) >>

Verifies a detached or inline Ed25519 signature against C<$manifest_path>.
Returns C<1> on success and C<0> on verification mismatch.

=item C<< AI::SaveTheModels::Integrity::Manifest->load_and_verify_manifest( $manifest_path, %opts ) >>

Reads C<$manifest_path> once via C<O_NOFOLLOW>, verifies the detached or
inline Ed25519 signature if C<public_key> is supplied, decodes JSON from the
verified buffer, and validates every file record (including strict ASCII
non-negative integer C<size> values). Returns the manifest hashref.

=item C<< AI::SaveTheModels::Integrity::Manifest->load_manifest($manifest_path) >>

Wrapper calling C<load_and_verify_manifest($manifest_path)> without
signature verification.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing symlink Ed25519 E<lt>kindE<gt> key file 'E<lt>pathE<gt>'> / C<ERROR: Refusing symlink Ed25519 signature file 'E<lt>pathE<gt>'>

Thrown when a key or detached signature path is a symbolic link.

=item C<ERROR: Offline manifest Ed25519 signature verification FAILED!>

Thrown by C<load_and_verify_manifest> when the signature does not verify
against the exact bytes read from disk.

=item C<ERROR: Invalid Ed25519 E<lt>kindE<gt> key length (E<lt>nE<gt> bytes).> / C<ERROR: Invalid Ed25519 signature length (E<lt>nE<gt> bytes).>

Thrown when decoded raw key bytes are not 32 bytes or signature bytes are not
64 bytes.

=item C<ERROR: Invalid manifest format ...> / C<ERROR: Invalid file size in manifest ...>

Thrown when decoded JSON lacks a C<files> arrayref, a record lacks a scalar
C<rel_path>, or a defined C<size> is not a non-negative ASCII integer.

=item C<ERROR: Models directory 'E<lt>dirE<gt>' does not exist.>

Thrown by C<export_dir> when C<$models_dir> is missing or cannot resolve via
C<realpath>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Manifest paths, keys, and
optional signature overrides are passed explicitly by callers.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Find>, L<File::Spec>, L<MIME::Base64>, L<POSIX>.

=item *

CPAN modules: L<Crypt::PK::Ed25519>, L<JSON::MaybeXS>, L<Moo>, L<Path::Tiny>.

=item *

Distribution modules: L<AI::SaveTheModels::Integrity::Ledger>,
L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. Relative paths recorded in manifests normalize Windows
backslashes to forward slashes.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

C<export_dir> buffers the serialized manifest JSON in memory and
C<load_and_verify_manifest> reads the entire manifest into memory before
signature verification.

=item *

Dotfiles, hidden directories, symbolic links, and C<*.part> files are skipped
during export.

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

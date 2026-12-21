package AI::SaveTheModels::Integrity::Manifest;
# ABSTRACT: Air-gapped JSON weight manifests with optional CryptX Ed25519 signing

use v5.36;

# VERSION

use Moo;
use Crypt::PK::Ed25519;
use File::Find qw(find);
use File::Spec;
use JSON::MaybeXS ();
use MIME::Base64 qw(decode_base64 encode_base64);
use Path::Tiny qw(path);
use POSIX qw(strftime);

use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Security qw(
  assert_not_symlink
  atomic_write_raw
  file_size_nosymlink
  sanitize_print
  sysopen_nosymlink_ro
);

sub _slurp_nosymlink ($file_path) {
    my $fh = sysopen_nosymlink_ro($file_path);
    local $/;
    my $raw = <$fh>;
    close $fh;
    return $raw // '';
}

sub _json_codec () {
    return JSON::MaybeXS->new( utf8 => 1, canonical => 1, pretty => 1 );
}

sub generate_keypair ($class) {
    my $kp = Crypt::PK::Ed25519->new->generate_key;
    return {
        private_pem => $kp->export_key_pem('private'),
        public_pem  => $kp->export_key_pem('public'),
        public_b64  => encode_base64( $kp->export_key_raw('public'), '' ),
        public_hex  => unpack( 'H*', $kp->export_key_raw('public') ),
    };
}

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

sub export_dir ( $class, $models_dir, $out_path, %opts ) {
    die "ERROR: Models directory '$models_dir' does not exist.\n"
      unless defined $models_dir && -d $models_dir;

    my $abs_base = eval { path($models_dir)->realpath };
    die "ERROR: Cannot resolve realpath of models directory '$models_dir'.\n"
      unless defined $abs_base && $abs_base->is_dir;

    my $metadata_by_rel = $opts{metadata} // {};
    my $ledger          = $opts{ledger};
    my $use_ledger      = $opts{use_ledger} ? 1 : 0;

    my @records;

    find(
        {
            no_chdir => 1,
            wanted   => sub {
                my $full = $File::Find::name;
                return if $full eq "$abs_base";
                if ( -l $full ) {
                    $File::Find::prune = 1;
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
                    size     => $size + 0,
                    sha256   => $sha,
                    source   => $meta->{source} // 'local',
                    repo     => $meta->{repo}   // '',
                };
            },
        },
        "$abs_base"
    );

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

sub verify_manifest_signature ( $class, $manifest_path, $public_key, %opts ) {
    assert_not_symlink($manifest_path);
    my $sig_path = $opts{sig_path} // "$manifest_path.sig";
    assert_not_symlink($sig_path) if !ref($sig_path) && -l $sig_path;

    my $payload = _slurp_nosymlink($manifest_path);
    my $pk      = _load_key( $public_key, 'public', 1 );
    my $sig_raw = _decode_sig( $opts{signature} // $sig_path, 1 );
    return $pk->verify_message( $sig_raw, $payload ) ? 1 : 0;
}

sub _validate_manifest_data ( $data, $manifest_path ) {
    die "ERROR: Invalid manifest format in '$manifest_path'.\n"
      unless ref($data) eq 'HASH' && ref( $data->{files} ) eq 'ARRAY';
    for my $f ( @{ $data->{files} } ) {
        die "ERROR: Invalid manifest file record in '$manifest_path'.\n"
          unless ref($f) eq 'HASH' && defined( $f->{rel_path} ) && !ref( $f->{rel_path} ) && length( $f->{rel_path} );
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

sub load_manifest ( $class, $manifest_path ) {
    return $class->load_and_verify_manifest($manifest_path);
}

=head1 NAME

AI::SaveTheModels::Integrity::Manifest - Air-gapped weight manifests with Ed25519 signatures

=head1 DESCRIPTION

Exports deterministic JSON archival manifests (relative paths, byte sizes,
SHA256 digests, and source provenance) for offline verification, with optional
L<Crypt::PK::Ed25519> detached signature generation and verification.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

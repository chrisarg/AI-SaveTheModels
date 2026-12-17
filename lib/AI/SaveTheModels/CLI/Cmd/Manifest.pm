package AI::SaveTheModels::CLI::Cmd::Manifest;
# ABSTRACT: Export, sign, or verify air-gapped JSON weight manifests

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Export, verify, or generate Ed25519 keys for offline weight manifests';
use File::Spec;

use AI::SaveTheModels::Integrity::Manifest;
use AI::SaveTheModels::Security qw(atomic_write_raw);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option out => (
    is     => 'ro',
    format => 's',
    short  => 'o',
    doc    => 'Output path for manifest export (default: <models-dir>/manifest.json)',
);

option manifest => (
    is     => 'ro',
    format => 's',
    doc    => 'Manifest file path for verify action',
);

option sign_key => (
    is     => 'ro',
    format => 's',
    doc    => 'Ed25519 private key (PEM/file) to sign exported manifest',
);

option public_key => (
    is     => 'ro',
    format => 's',
    doc    => 'Ed25519 public key (PEM/base64/hex/file) to verify manifest signature',
);

option key_prefix => (
    is      => 'ro',
    format  => 's',
    default => sub { 'stm-ed25519' },
    doc     => 'Output filename prefix for keygen action (default: stm-ed25519)',
);

sub run ($self) {
    my $action = shift(@ARGV) // 'export';
    my $app    = $self->build_app;

    if ( $action eq 'export' ) {
        my $out = $self->out // File::Spec->catfile( $app->models_dir, 'manifest.json' );
        my $m   = $app->export_manifest(
            $out,
            ( defined $self->sign_key ? ( sign_key => $self->sign_key ) : () ),
        );
        print "==> Exported manifest ($m->{file_count} file(s)) to $out\n";
        print "==> Wrote Ed25519 signature to $out.sig\n" if defined $self->sign_key;
        return 0;
    }

    if ( $action eq 'verify' ) {
        my $mf = $self->manifest // $self->out // File::Spec->catfile( $app->models_dir, 'manifest.json' );
        if ( defined $self->public_key ) {
            my $sig_ok = AI::SaveTheModels::Integrity::Manifest->verify_manifest_signature(
                $mf, $self->public_key
            );
            if ( !$sig_ok ) {
                warn "ERROR: Ed25519 signature verification FAILED for $mf\n";
                return 1;
            }
            print "==> Ed25519 signature OK for $mf\n";
        }
        my $rep = $app->verify(
            offline    => 1,
            manifest   => $mf,
            public_key => $self->public_key,
        );
        my $c = $rep->{counts};
        printf "==> Manifest audit: PASS=%d FAIL=%d MISSING=%d NO_HASH=%d\n",
          $c->{PASS}, $c->{FAIL}, $c->{MISSING}, $c->{NO_HASH};
        return $rep->{ok} ? 0 : 1;
    }

    if ( $action eq 'keygen' ) {
        my $kp   = AI::SaveTheModels::Integrity::Manifest->generate_keypair;
        my $pref = $self->key_prefix;
        atomic_write_raw( "$pref.key.pem", $kp->{private_pem}, mode => oct('0600') );
        atomic_write_raw( "$pref.pub.pem", $kp->{public_pem},  mode => oct('0644') );
        print "==> Generated Ed25519 keypair:\n"
          . "  Private: $pref.key.pem (mode 0600)\n"
          . "  Public:  $pref.pub.pem\n"
          . "  Base64:  $kp->{public_b64}\n";
        return 0;
    }

    warn "ERROR: Unknown manifest action '$action' (expected: export, verify, keygen).\n";
    return 2;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Manifest - stm manifest subcommand

=head1 DESCRIPTION

Implements C<stm manifest export>, C<stm manifest verify>, and
C<stm manifest keygen> for air-gapped archival verification with C<CryptX>
Ed25519 signatures.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

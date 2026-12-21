package AI::SaveTheModels::CLI::Cmd::Manifest;
# ABSTRACT: Export, sign, or verify air-gapped JSON weight manifests

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Export, verify, or generate Ed25519 keys for offline weight manifests';
use File::Spec;

use AI::SaveTheModels::Integrity::Manifest;
use AI::SaveTheModels::Security qw(atomic_write_raw sanitize_print);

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
    default => sub {'stm-ed25519'},
    doc     => 'Output filename prefix for keygen action (default: stm-ed25519)',
);

=for architecture
Multiplexes three manifest lifecycle actions (`export`, `verify`, `keygen`)
selected via the first remaining positional argument in `@ARGV` (defaulting to
`export`). During `verify`, signature verification and JSON decoding execute in
a single file read inside `AI::SaveTheModels::Integrity::Auditor::audit_offline`
(via `Manifest->load_and_verify_manifest`) so a concurrent swap cannot desync
the signed bytes from the audited entries. Key generation writes private keys
with atomic `fchmod 0600` before returning.

=cut

#-----------------------------------------------------------------------------
# Purpose : Dispatch `stm manifest` actions (export, verify, keygen) for
#           air-gapped JSON weight manifests and Ed25519 keypairs/signatures.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Manifest instance.
# Returns : 0 on success, 1 on verify error or audit failure, 2 on unknown
#           action name.
# Throws  : Propagates fatal errors from export_manifest, generate_keypair, or
#           atomic_write_raw (verify catches errors and prints sanitized warn).
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Parse positional action word (default: export).
    my $action = shift(@ARGV) // 'export';
    my $app    = $self->build_app;

    # Phase 2: Export SHA256 manifest and optional detached Ed25519 signature.
    if ( $action eq 'export' ) {
        my $out = $self->out // File::Spec->catfile( $app->models_dir, 'manifest.json' );
        my $m
          = $app->export_manifest( $out,
            ( defined $self->sign_key ? ( sign_key => $self->sign_key ) : () ),
          );
        print "==> Exported manifest ($m->{file_count} file(s)) to $out\n";
        print "==> Wrote Ed25519 signature to $out.sig\n" if defined $self->sign_key;
        return 0;
    }

    # Phase 3: Single-read Ed25519 verify + offline SHA256 audit.
    if ( $action eq 'verify' ) {
        my $mf = $self->manifest // $self->out
          // File::Spec->catfile( $app->models_dir, 'manifest.json' );
        # Security invariant (SEC-12): Verify signature and decode manifest in a single read
        # inside audit_offline to eliminate multi-read manifest TOCTOU windows.
        local $@;    # Preserve caller $@ across eval boundary
        my $rep = eval {
            $app->verify(
                offline    => 1,
                manifest   => $mf,
                public_key => $self->public_key,
            );
        };
        if ( my $err = $@ ) {
            warn sanitize_print($err) . "\n";
            return 1;
        }
        print "==> Ed25519 signature OK for $mf\n" if defined $self->public_key;
        for my $w ( @{ $rep->{warnings} // [] } ) {
            warn "WARN: " . sanitize_print($w) . "\n";
        }
        if ( @{ $rep->{unlisted} // [] } ) {
            warn "WARN: "
              . scalar( @{ $rep->{unlisted} } )
              . " unlisted file(s) present in models_dir.\n";
        }
        my $c = $rep->{counts};
        printf "==> Manifest audit: PASS=%d FAIL=%d MISSING=%d NO_HASH=%d\n",
          $c->{PASS}, $c->{FAIL}, $c->{MISSING}, $c->{NO_HASH};
        return $rep->{ok} ? 0 : 1;
    }

    # Phase 4: Generate Ed25519 keypair with mode-0600 private key.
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

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Manifest - stm manifest subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Manifest>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm manifest keygen [--key-prefix archive-key]
    stm manifest export [-o|--out manifest.json] [--sign-key archive-key.key.pem]
    stm manifest verify [--manifest manifest.json] [--public-key archive-key.pub.pem]

=head1 DESCRIPTION

Implements C<stm manifest export>, C<stm manifest verify>, and
C<stm manifest keygen> for air-gapped archival verification with C<CryptX>
Ed25519 signatures.

In C<verify> mode, signature verification and manifest JSON parsing occur in a
single read inside L<AI::SaveTheModels::Integrity::Auditor/audit_offline> to
prevent TOCTOU swaps between verification and auditing. Symlinked key and
signature files are rejected. If an adjacent C<.sig> file exists and
C<--public-key> is omitted, a warning is emitted.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<-o>, C<--out FILE>

String. Output path for manifest C<export> (default:
C<< <models-dir>/manifest.json >>). Also used as fallback manifest path during
C<verify> if C<--manifest> is omitted.

=item C<--manifest FILE>

String. Manifest file path for C<verify> action (default: C<--out> or
C<< <models-dir>/manifest.json >>).

=item C<--sign-key KEY>

String. Ed25519 private key (PEM/file) used to write a detached C<.sig> file
during C<export>.

=item C<--public-key KEY>

String. Ed25519 public key (PEM/base64/hex/file) used to verify the detached
manifest signature during C<verify>.

=item C<--key-prefix PREFIX>

String. Output filename prefix for C<keygen> action (default: C<stm-ed25519>),
producing C<< <prefix>.key.pem >> (mode C<0600>) and C<< <prefix>.pub.pem >>
(mode C<0644>).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Dispatches the positional action (C<export>, C<verify>, or C<keygen>; defaults
to C<export>) and returns C<0>, C<1>, or C<2>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Unknown manifest action 'E<lt>actionE<gt>' (expected: export, verify, keygen).>

Returned with exit code C<2> for unrecognized positional actions.

=item C<ERROR: Refusing symlink Ed25519 E<lt>kindE<gt> key/signature file 'E<lt>pathE<gt>'.>

Emitted (exit code C<1> during C<verify>) when a key or C<.sig> path is a
symbolic link.

=item C<WARN: Detached signature 'E<lt>pathE<gt>.sig' exists alongside manifest, but --public-key was not supplied (signature not verified).>

Emitted when verifying a signed manifest without passing C<--public-key>.

=item C<WARN: E<lt>nE<gt> unlisted file(s) present in models_dir.>

Emitted when extra files exist in C<--models-dir> that are absent from the
manifest.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Operates on files in C<--models-dir> (or explicit C<--out>/C<--manifest> paths)
and writes Ed25519 keypairs via atomic C<fchmod> C<0600>/C<0644>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Spec>.

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>, L<CryptX> (via
L<AI::SaveTheModels::Integrity::Manifest>).

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>,
L<AI::SaveTheModels::Integrity::Manifest>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

C<stm manifest verify> warns on unlisted extra files in C<--models-dir> but
does not expose C<--strict>; use C<stm verify --offline --strict> to fail on
unlisted files.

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

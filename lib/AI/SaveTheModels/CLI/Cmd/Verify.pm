package AI::SaveTheModels::CLI::Cmd::Verify;
# ABSTRACT: Online (HF/TheAIDB) and air-gapped offline deep SHA256 weight verification

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Deep on-disk SHA256 integrity audit (online or air-gapped --offline)';

use AI::SaveTheModels::Security qw(sanitize_print);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option offline => (
    is  => 'ro',
    doc => 'Audit offline against a local exported manifest JSON (air-gapped)',
);

option manifest => (
    is     => 'ro',
    format => 's',
    doc    => 'Path to local manifest JSON for --offline verification',
);

option public_key => (
    is     => 'ro',
    format => 's',
    doc    => 'Optional Ed25519 public key (PEM/base64/hex/file) to verify manifest signature',
);

option source => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated online verification sources (e.g. huggingface,theaidb)',
);

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub {'all'},
    doc     => 'Comma-separated model tiers to audit online (default: all)',
);

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated specific model IDs to audit online',
);

option strict => (
    is  => 'ro',
    doc => 'Fail offline audit if unlisted extra files are present in --models-dir',
);

#-----------------------------------------------------------------------------
# Purpose : Execute a deep uncached on-disk SHA256 audit (online or offline
#           air-gapped) and print terminal-sanitized per-file verdicts.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Verify instance.
# Returns : 0 when audit passes, 1 on any FAIL/MISSING/NO_HASH or strict-mode
#           unlisted file violation.
# Throws  : Propagates manifest/signature/config errors from verify().
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Dispatch online or offline audit with optional --strict flag.
    my $app = $self->build_app;
    my $rep = $app->verify(
        offline => $self->offline ? 1 : 0,
        ( defined $self->manifest   ? ( manifest   => $self->manifest )   : () ),
        ( defined $self->public_key ? ( public_key => $self->public_key ) : () ),
        strict => $self->strict ? 1 : 0,
        tiers  => $self->split_csv( $self->tiers ),
        models => $self->split_csv( $self->models ),
        ( defined $self->source ? ( verify_sources => $self->split_csv( $self->source ) ) : () ),
    );

    # Phase 2: Emit sanitized warnings, per-file results, and unlisted files.
    # Security invariant (SEC-15): Sanitize untrusted manifest/remote fields before terminal output.
    for my $w ( @{ $rep->{warnings} // [] } ) {
        warn "WARN: " . sanitize_print($w) . "\n";
    }
    for my $r ( @{ $rep->{results} } ) {
        printf "[%-7s] %s/%s (%s)\n",
          sanitize_print( $r->{status} ),
          sanitize_print( $r->{model_id} ),
          sanitize_print( $r->{rel_path} ),
          sanitize_print( $r->{detail} );
    }
    if ( @{ $rep->{unlisted} // [] } ) {
        warn "WARN: "
          . scalar( @{ $rep->{unlisted} } )
          . " unlisted file(s) present in models_dir:\n";
        for my $u ( @{ $rep->{unlisted} } ) {
            warn "  [UNLISTED] " . sanitize_print($u) . "\n";
        }
    }

    # Phase 3: Print aggregate summary counts and return pass/fail exit code.
    my $c = $rep->{counts};
    printf "==> Verify (%s) summary: PASS=%d FAIL=%d MISSING=%d NO_HASH=%d\n",
      $rep->{mode}, $c->{PASS}, $c->{FAIL}, $c->{MISSING}, $c->{NO_HASH};

    return $rep->{ok} ? 0 : 1;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Verify - stm verify subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Verify> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm verify --offline --manifest manifest.json --public-key archive-key.pub.pem --strict
    stm verify --source huggingface,theaidb --tiers sweetspot

=head1 DESCRIPTION

Implements C<stm verify> for uncached deep SHA256 auditing against live
sources (Hugging Face / C<theaidb.org>) or air-gapped local manifests
(C<--offline>), bypassing C<.verified_hashes.json>.

All untrusted manifest and remote metadata fields are sanitized via
L<AI::SaveTheModels::Security/sanitize_print> to prevent C0/C1/Bidi terminal
escape injection. In offline mode, empty C<files: []> manifests fail by
default, symlinked key/signature files are rejected, and adjacent unverified
C<.sig> files emit a warning when C<--public-key> is omitted.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--offline>

Boolean flag (default: off). Audit offline against a local exported manifest
JSON (air-gapped).

=item C<--manifest FILE>

String. Path to local manifest JSON for C<--offline> verification (default:
C<< <models-dir>/manifest.json >>).

=item C<--public-key KEY>

String. Optional Ed25519 public key (PEM/base64/hex/file) to verify the
detached C<< <manifest>.sig >> signature.

=item C<--source LIST>

String. Comma-separated online verification sources (e.g.,
C<huggingface,theaidb>).

=item C<--tiers LIST>

String. Comma-separated model tiers to audit online (default: C<all>).

=item C<--models LIST>

String. Comma-separated specific model IDs to audit online (overrides
C<--tiers>).

=item C<--strict>

Boolean flag (default: off). Fail offline audit if unlisted extra files are
present in C<--models-dir>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Invokes C<< $app->verify >>, prints sanitized warnings, per-file statuses,
unlisted files, and summary counts, and returns C<0> on pass or C<1> on
failure.

=back

=head1 DIAGNOSTICS

=over 4

=item C<WARN: Detached signature 'E<lt>pathE<gt>.sig' exists alongside manifest, but --public-key was not supplied (signature not verified).>

Emitted when verifying a signed manifest without C<--public-key>.

=item C<WARN: E<lt>nE<gt> unlisted file(s) present in models_dir:>

Followed by sanitized C<[UNLISTED]> paths; causes exit code C<1> when
C<--strict> is enabled.

=item C<ERROR: Refusing symlink Ed25519 E<lt>kindE<gt> key/signature file 'E<lt>pathE<gt>'.>

Thrown when an Ed25519 key or signature file is a symbolic link.

=item C<Offline manifest contains zero file entries (pass allow_empty =E<gt> 1 to allow).>

Thrown in offline mode when a manifest contains an empty C<files: []> array.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Audits files under C<--models-dir>. Honors C<HF_TOKEN> (scoped strictly to
C<https://huggingface.co>) in online mode.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>,
L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

None reported.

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

package AI::SaveTheModels::Integrity::Auditor;
# ABSTRACT: Online (HF + TheAIDB) and air-gapped offline deep SHA256 bit-rot auditor

use v5.36;

# VERSION

use Moo;
use Feature::Compat::Try;
use File::Find      qw(find);
use Path::Tiny      qw(path);
use Types::Standard qw(InstanceOf Maybe);

use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Integrity::Manifest;
use AI::SaveTheModels::Security qw(
  file_size_nosymlink
  rel_to_local
  sanitize_print
);
use AI::SaveTheModels::Source::Registry;

has sources => (
    is      => 'ro',
    isa     => Maybe [ InstanceOf ['AI::SaveTheModels::Source::Registry'] ],
    default => sub {undef},
);

=for security
Offline and online audits intentionally bypass `.verified_hashes.json` and
stream every file through SHA256 via `Integrity::Ledger->sha256_file`
(`O_NOFOLLOW`) so silent bit-rot or post-download tampering cannot hide behind
cached stat fingerprints. In offline mode, `load_and_verify_manifest` reads and
verifies the Ed25519 signature over a single in-memory buffer (eliminating
multi-read TOCTOU races), refuses symlinked manifest/key/signature files,
emits a warning when a detached `.sig` exists without `--public-key`, rejects
vacuously empty `files: []` manifests unless `allow_empty => 1` is passed, and
scans `models_dir` (pruning symlinks and dotfiles) for unexpected unlisted
files that fail the audit when `strict => 1` is enabled.

=cut

#-----------------------------------------------------------------------------
# Purpose : Verify a single local model file against expected size and SHA256
#           by streaming bytes directly (bypassing .verified_hashes.json).
# Args    : $self - AI::SaveTheModels::Integrity::Auditor instance.
#           %spec - Named specification keys:
#                   dest     => Local filesystem path to audit
#                   rel_path => Relative path for reporting (defaults to dest)
#                   model_id => Untrusted model identifier (sanitized)
#                   size     => Optional expected ASCII non-negative byte count
#                   sha256   => Optional expected 64-hex SHA256 digest
# Returns : HashRef result record with keys status (PASS|FAIL|MISSING|NO_HASH),
#           model_id, rel_path, dest, detail, and optional actual_size,
#           expected_size, actual_sha256, and expected_sha256.
# Throws  : Propagates I/O or symlink-refusal errors from Ledger->sha256_file.
#-----------------------------------------------------------------------------
sub _audit_local_file ( $self, %spec ) {
    my $dest     = $spec{dest};
    my $rel      = $spec{rel_path} // $dest;
    my $exp_size = $spec{size};
    my $exp_sha  = lc( $spec{sha256} // '' );
    # Security invariant (SEC-15): Sanitize untrusted model_id before reporting/logging.
    my $model_id = sanitize_print( $spec{model_id} // '' );

    # Phase 1: Confirm target exists as a regular non-symlink file.
    my $local_size = file_size_nosymlink($dest);
    if ( !defined $local_size ) {
        return {
            status   => 'MISSING',
            model_id => $model_id,
            rel_path => $rel,
            dest     => $dest,
            detail   => 'file missing or symlink',
        };
    }

    # Phase 2: Validate expected byte length strictly before full hashing.
    # Security invariant (SEC-16): Validate expected size strictly as ASCII non-negative integer.
    if ( defined $exp_size ) {
        if ( ref($exp_size) || $exp_size !~ /\A[0-9]+\z/ ) {
            return {
                status      => 'FAIL',
                model_id    => $model_id,
                rel_path    => $rel,
                dest        => $dest,
                actual_size => $local_size,
                detail      => 'invalid expected size value',
            };
        }
        if ( $local_size != $exp_size ) {
            return {
                status        => 'FAIL',
                model_id      => $model_id,
                rel_path      => $rel,
                dest          => $dest,
                expected_size => $exp_size + 0,    # Force numeric JSON type
                actual_size   => $local_size,
                detail        => "size mismatch (local=$local_size expected=$exp_size)",
            };
        }
    }

    # Phase 3: Stream full file through SHA256 when an expected digest exists.
    if ( length($exp_sha) == 64 ) {
        # DEFENSIVE: Intentionally bypass .verified_hashes.json for true bit-rot detection.
        my $actual_sha = AI::SaveTheModels::Integrity::Ledger->sha256_file($dest);
        if ( $actual_sha ne $exp_sha ) {
            return {
                status          => 'FAIL',
                model_id        => $model_id,
                rel_path        => $rel,
                dest            => $dest,
                expected_sha256 => $exp_sha,
                actual_sha256   => $actual_sha,
                detail          => 'SHA256 mismatch (bit-rot or tampering)',
            };
        }

        return {
            status        => 'PASS',
            model_id      => $model_id,
            rel_path      => $rel,
            dest          => $dest,
            actual_sha256 => $actual_sha,
            actual_size   => $local_size,
            detail        => 'sha256 ok',
        };
    }

    return {
        status      => 'NO_HASH',
        model_id    => $model_id,
        rel_path    => $rel,
        dest        => $dest,
        actual_size => $local_size,
        detail      => defined($exp_size)
        ? 'size ok (no upstream SHA256)'
        : 'present (no upstream hash/size)',
    };
}

#-----------------------------------------------------------------------------
# Purpose : Perform an air-gapped integrity audit of models_dir against a
#           local JSON manifest with optional Ed25519 signature verification.
# Args    : $self          - AI::SaveTheModels::Integrity::Auditor instance.
#           $models_dir    - Root directory containing local model files.
#           $manifest_path - Path to JSON manifest produced by Manifest.
#           %opts          - Optional named arguments:
#                            public_key  => Ed25519 key path/PEM/hex/base64/raw
#                            sig_path    => Override detached .sig path
#                            signature   => Inline signature bytes/encoded str
#                            allow_empty => Bool; permit files: [] manifest
#                            strict      => Bool; fail on unlisted extra files
# Returns : HashRef summary with mode ('offline'), ok (Bool), counts HashRef,
#           results ArrayRef, warnings ArrayRef, and unlisted ArrayRef.
# Throws  : Dies on missing/symlink manifest, failed Ed25519 verification,
#           invalid manifest schema, or rel_to_local path-traversal errors.
#-----------------------------------------------------------------------------
sub audit_offline ( $self, $models_dir, $manifest_path, %opts ) {
    # Phase 1: Load manifest and verify Ed25519 signature atomically in one read.
    # Security invariant (SEC-12): Verify signature and decode manifest in a single read.
    my $manifest = AI::SaveTheModels::Integrity::Manifest->load_and_verify_manifest(
        $manifest_path,
        ( defined $opts{public_key} ? ( public_key => $opts{public_key} ) : () ),
        ( defined $opts{sig_path}   ? ( sig_path   => $opts{sig_path} )   : () ),
        ( defined $opts{signature}  ? ( signature  => $opts{signature} )  : () ),
    );

    # Warn if a detached signature is present but verification was not requested.
    my @warnings;
    my $sig_path = $opts{sig_path} // "$manifest_path.sig";
    if ( !( defined $opts{public_key} && length $opts{public_key} ) && -e $sig_path ) {
        push @warnings,
            "Detached signature '"
          . sanitize_print($sig_path)
          . "' exists alongside manifest, but --public-key was not supplied (signature not verified).";
    }

    # Phase 2: Audit every manifest-listed file against size and SHA256.
    my %counts = map { $_ => 0 } qw(PASS FAIL MISSING NO_HASH);
    my ( @results, %listed_rel );

    for my $f ( @{ $manifest->{files} } ) {
        my $rel  = $f->{rel_path};
        my $dest = rel_to_local( $models_dir, $rel );
        ( my $norm_rel = $rel ) =~ s{\\}{/}g;
        $listed_rel{$norm_rel} = 1;
        my $res = $self->_audit_local_file(
            dest     => $dest,
            rel_path => $rel,
            model_id => sanitize_print( $f->{model_id} // '' ),
            size     => $f->{size},
            sha256   => $f->{sha256} // '',
        );
        $counts{ $res->{status} }++;
        push @results, $res;
    }

    # Phase 3: Reject empty manifests unless explicitly opted in.
    # Security invariant (SEC-12): Refuse vacuous PASS on empty files: [] manifests by default.
    my $empty_fail = ( !@{ $manifest->{files} } && !$opts{allow_empty} ) ? 1 : 0;
    if ($empty_fail) {
        push @warnings,
          'Offline manifest contains zero file entries (pass allow_empty => 1 to allow).';
    }

    # Phase 4: Walk models_dir (pruning symlinks/dotfiles) to report unlisted files.
    # Security invariant (SEC-12): Scan models_dir for unexpected unlisted files.
    my @unlisted;
    if ( defined $models_dir && -d $models_dir ) {
        my $abs_base      = eval                    { path($models_dir)->realpath };
        my $real_manifest = eval                    { path($manifest_path)->realpath };
        my $real_sig      = ( -e $sig_path ) ? eval { path($sig_path)->realpath } : undef;
        if ( defined $abs_base && $abs_base->is_dir ) {
            find(
                {   no_chdir => 1,
                    wanted   => sub {
                        my $full = $File::Find::name;
                        return if $full eq "$abs_base";
                        if ( -l $full ) {
                            $File::Find::prune = 1;    # Never traverse into symlinked paths
                            return;
                        }
                        my $base_name = path($full)->basename;
                        if ( $base_name =~ /\A\./ ) {
                            $File::Find::prune = 1 if -d $full;
                            return;
                        }
                        return unless -f $full;
                        return if $base_name =~ /\.part\z/i;

                        # Exclude manifest and detached signature if stored inside models_dir.
                        my $rf = eval { path($full)->realpath };
                        return
                          if defined($rf) && defined($real_manifest) && "$rf" eq "$real_manifest";
                        return if defined($rf) && defined($real_sig) && "$rf" eq "$real_sig";

                        my $rel = path($full)->relative($abs_base)->stringify;
                        $rel =~ s{\\}{/}g;
                        push @unlisted, $rel unless $listed_rel{$rel};
                    },
                },
                "$abs_base"
            );
            @unlisted = sort @unlisted;
        }
    }

    my $strict_fail = ( $opts{strict} && @unlisted ) ? 1 : 0;

    return {
        mode => 'offline',
        ok   => ( $counts{FAIL} == 0 && $counts{MISSING} == 0 && !$empty_fail && !$strict_fail )
        ? 1
        : 0,
        counts   => \%counts,
        results  => \@results,
        warnings => \@warnings,
        unlisted => \@unlisted,
    };
}

#-----------------------------------------------------------------------------
# Purpose : Perform a live online integrity audit of selected catalog models
#           against configured upstream sources with optional cross-check.
# Args    : $self   - AI::SaveTheModels::Integrity::Auditor instance.
#           $schema - Loaded config schema providing sources, defaults, and
#                     select_models().
#           %opts   - Optional named arguments:
#                     models_dir     => Local root directory (default '.')
#                     verify_sources => ArrayRef of source IDs for cross-check
#                     tiers          => Tier filter passed to select_models
#                     models         => Model filter passed to select_models
# Returns : HashRef summary with mode ('online'), ok (Bool), counts HashRef,
#           results ArrayRef, and errors ArrayRef.
# Throws  : Traps per-model resolution exceptions into errors; propagates
#           unexpected hashing/I/O errors from _audit_local_file.
#-----------------------------------------------------------------------------
sub audit_online ( $self, $schema, %opts ) {
    # Phase 1: Resolve registry, verification sources, and target model list.
    my $models_dir = $opts{models_dir} // '.';
    my $sources    = $self->sources
      // AI::SaveTheModels::Source::Registry->new( sources_config => $schema->sources, );
    my $verify_sources = $opts{verify_sources} // $schema->defaults->{verify_sources}
      // ['huggingface'];
    my $selected = $schema->select_models(
        tiers  => $opts{tiers},
        models => $opts{models},
    );

    my %counts = map { $_ => 0 } qw(PASS FAIL MISSING NO_HASH);
    my ( @results, @errors );

    # Phase 2: Resolve each model and deep-hash every upstream-declared file.
    for my $m (@$selected) {
        my $resolved;
        try {
            $resolved = $sources->resolve_model(
                $m,
                models_dir => $models_dir,
                defaults   => $schema->defaults,
            );
        }
        catch ($e) {
            chomp $e;
            push @errors, { model_id => $m->id, error => sanitize_print($e) };
            $counts{FAIL}++;
            push @results,
              { status   => 'FAIL',
                model_id => $m->id,
                rel_path => '',
                dest     => '',
                detail   => "resolution failed: " . sanitize_print($e),
              };
            next;
        }

        for my $f ( @{ $resolved->{files} } ) {
            my $res = $self->_audit_local_file(
                dest     => $f->{dest},
                rel_path => $f->{rel_path},
                model_id => $m->id,
                size     => $f->{size},
                sha256   => $f->{sha256},
            );

            # Optional independent multi-source cross-verification (e.g. HF + TheAIDB)
            if (   $res->{status} eq 'PASS'
                && @$verify_sources > 1
                && length( $f->{repo}            // '' )
                && length( $res->{actual_sha256} // '' ) )
            {
                my $xv
                  = $sources->cross_verify_hash( $f->{repo}, $f->{rel_path}, $res->{actual_sha256},
                    $verify_sources, );
                $res->{cross_verify} = $xv;
                if ( $xv->{status} eq 'MISMATCH' ) {
                    $res->{status} = 'FAIL';
                    $res->{detail} = 'cross-source SHA256 mismatch';
                }
            }

            $counts{ $res->{status} }++;
            push @results, $res;
        }
    }

    return {
        mode    => 'online',
        ok      => ( $counts{FAIL} == 0 && $counts{MISSING} == 0 && !@errors ) ? 1 : 0,
        counts  => \%counts,
        results => \@results,
        errors  => \@errors,
    };
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Integrity::Auditor - Online and air-gapped deep SHA256 bit-rot auditor

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Integrity::Auditor>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Integrity::Auditor;

    my $auditor = AI::SaveTheModels::Integrity::Auditor->new;

    # Air-gapped offline verification against a signed manifest
    my $offline = $auditor->audit_offline(
        '/var/lib/models',
        '/var/lib/models/manifest.json',
        public_key => '/etc/stm/archive.pub',
        strict     => 1,
    );
    die "Audit failed\n" unless $offline->{ok};

    # Online verification against configured upstream sources
    my $online = $auditor->audit_online(
        $schema,
        models_dir => '/var/lib/models',
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Integrity::Auditor> audits local model weight archives by
streaming every file through SHA256 via
L<AI::SaveTheModels::Integrity::Ledger/sha256_file> (opened with
C<O_NOFOLLOW>) and intentionally bypassing the C<.verified_hashes.json> stat
cache so silent bit-rot or tampering is always detected.

Two audit modes are provided:

=over 4

=item *

B<Offline mode> (C<audit_offline>) — Verifies a local directory against a JSON
manifest (optionally Ed25519-signed) using a single atomic read in
L<AI::SaveTheModels::Integrity::Manifest/load_and_verify_manifest>. Rejects
empty C<files: []> manifests unless C<< allow_empty => 1 >> is supplied, warns
when an adjacent C<.sig> file is unverified, and scans C<$models_dir> for
unlisted extra files (failing the audit when C<< strict => 1 >> is set).

=item *

B<Online mode> (C<audit_online>) — Resolves selected catalog entries through
L<AI::SaveTheModels::Source::Registry> and optionally cross-verifies matching
SHA256 digests across multiple configured sources (such as Hugging Face and
C<theaidb.org>).

=back

=head1 ATTRIBUTES

=over 4

=item C<sources>

Optional read-only L<AI::SaveTheModels::Source::Registry> instance used by
C<audit_online>. Defaults to C<undef>, in which case a registry is constructed
from C<< $schema->sources >>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $auditor->audit_offline( $models_dir, $manifest_path, %opts ) >>

Audits every file listed in C<$manifest_path> inside C<$models_dir>. Accepts
optional keys C<public_key>, C<sig_path>, C<signature>, C<allow_empty>
(default false), and C<strict> (default false). Returns a hashref containing
C<mode> (C<'offline'>), C<ok>, C<counts>, C<results>, C<warnings>, and
C<unlisted>.

=item C<< $auditor->audit_online( $schema, %opts ) >>

Resolves selected models from C<$schema> and audits their local files against
upstream metadata. Accepts optional keys C<models_dir> (default C<'.'>),
C<verify_sources>, C<tiers>, and C<models>. Returns a hashref containing
C<mode> (C<'online'>), C<ok>, C<counts>, C<results>, and C<errors>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<Detached signature 'E<lt>pathE<gt>.sig' exists alongside manifest, but --public-key was not supplied (signature not verified).>

Recorded in C<< $report->{warnings} >> when an adjacent C<.sig> file is found
during C<audit_offline> without a C<public_key> argument.

=item C<Offline manifest contains zero file entries (pass allow_empty =E<gt> 1 to allow).>

Recorded in C<< $report->{warnings} >> with C<< ok => 0 >> when an offline
manifest lists no files and C<allow_empty> is false.

=item C<invalid expected size value> / C<size mismatch (local=E<lt>nE<gt> expected=E<lt>mE<gt>)>

Per-file C<FAIL> status emitted when an expected size is not a non-negative
ASCII integer or differs from the on-disk file length.

=item C<SHA256 mismatch (bit-rot or tampering)> / C<cross-source SHA256 mismatch>

Per-file C<FAIL> status emitted when the streamed digest does not match the
manifest/upstream digest or disagrees with a secondary verification source.

=item C<file missing or symlink>

Per-file C<MISSING> status emitted when a listed path is absent or is a
symbolic link.

=item C<ERROR: Refusing symlink Ed25519 ...> / C<ERROR: Offline manifest Ed25519 signature verification FAILED!>

Propagated from L<AI::SaveTheModels::Integrity::Manifest> when key, signature,
or manifest verification fails.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Source credentials and
cache directories used during C<audit_online> are configured via C<$schema>
and L<AI::SaveTheModels::Source::Registry>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Find>.

=item *

CPAN modules: L<Feature::Compat::Try>, L<Moo>, L<Path::Tiny>,
L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Integrity::Ledger>,
L<AI::SaveTheModels::Integrity::Manifest>, L<AI::SaveTheModels::Security>,
L<AI::SaveTheModels::Source::Registry>.

=back

=head1 INCOMPATIBILITIES

None reported. Path separators in relative manifest paths are normalized from
backslashes to forward slashes before comparison against scanned files.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

During C<audit_offline>, dotfiles, hidden directories, symbolic links, and
C<*.part> staging files are excluded from the C<unlisted> scan.

=item *

If C<< path($models_dir)->realpath >> fails during C<audit_offline>, the
unlisted-file directory walk is skipped silently and C<unlisted> is returned
empty.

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

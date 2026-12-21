package AI::SaveTheModels::Integrity::Auditor;
# ABSTRACT: Online (HF + TheAIDB) and air-gapped offline deep SHA256 bit-rot auditor

use v5.36;

# VERSION

use Moo;
use Feature::Compat::Try;
use File::Find qw(find);
use Path::Tiny qw(path);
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
    default => sub { undef },
);

sub _audit_local_file ( $self, %spec ) {
    my $dest     = $spec{dest};
    my $rel      = $spec{rel_path} // $dest;
    my $exp_size = $spec{size};
    my $exp_sha  = lc( $spec{sha256} // '' );
    # Security invariant (SEC-15): Sanitize untrusted model_id before reporting/logging.
    my $model_id = sanitize_print( $spec{model_id} // '' );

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
                expected_size => $exp_size + 0,
                actual_size   => $local_size,
                detail        => "size mismatch (local=$local_size expected=$exp_size)",
            };
        }
    }

    if ( length($exp_sha) == 64 ) {
        # Intentionally bypasses .verified_hashes.json for true bit-rot detection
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
        detail      => defined($exp_size) ? 'size ok (no upstream SHA256)' : 'present (no upstream hash/size)',
    };
}

sub audit_offline ( $self, $models_dir, $manifest_path, %opts ) {
    # Security invariant (SEC-12): Verify signature and decode manifest in a single read.
    my $manifest = AI::SaveTheModels::Integrity::Manifest->load_and_verify_manifest(
        $manifest_path,
        ( defined $opts{public_key} ? ( public_key => $opts{public_key} ) : () ),
        ( defined $opts{sig_path}   ? ( sig_path   => $opts{sig_path} )   : () ),
        ( defined $opts{signature}  ? ( signature  => $opts{signature} )  : () ),
    );

    my @warnings;
    my $sig_path = $opts{sig_path} // "$manifest_path.sig";
    if ( !( defined $opts{public_key} && length $opts{public_key} ) && -e $sig_path ) {
        push @warnings,
          "Detached signature '" . sanitize_print($sig_path)
          . "' exists alongside manifest, but --public-key was not supplied (signature not verified).";
    }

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

    # Security invariant (SEC-12): Refuse vacuous PASS on empty files: [] manifests by default.
    my $empty_fail = ( !@{ $manifest->{files} } && !$opts{allow_empty} ) ? 1 : 0;
    if ($empty_fail) {
        push @warnings, 'Offline manifest contains zero file entries (pass allow_empty => 1 to allow).';
    }

    # Security invariant (SEC-12): Scan models_dir for unexpected unlisted files.
    my @unlisted;
    if ( defined $models_dir && -d $models_dir ) {
        my $abs_base      = eval { path($models_dir)->realpath };
        my $real_manifest = eval { path($manifest_path)->realpath };
        my $real_sig      = ( -e $sig_path ) ? eval { path($sig_path)->realpath } : undef;
        if ( defined $abs_base && $abs_base->is_dir ) {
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

                        my $rf = eval { path($full)->realpath };
                        return if defined($rf) && defined($real_manifest) && "$rf" eq "$real_manifest";
                        return if defined($rf) && defined($real_sig)      && "$rf" eq "$real_sig";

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
        mode     => 'offline',
        ok       => ( $counts{FAIL} == 0 && $counts{MISSING} == 0 && !$empty_fail && !$strict_fail ) ? 1 : 0,
        counts   => \%counts,
        results  => \@results,
        warnings => \@warnings,
        unlisted => \@unlisted,
    };
}

sub audit_online ( $self, $schema, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $sources    = $self->sources // AI::SaveTheModels::Source::Registry->new(
        sources_config => $schema->sources,
    );
    my $verify_sources =
      $opts{verify_sources} // $schema->defaults->{verify_sources} // ['huggingface'];
    my $selected = $schema->select_models(
        tiers  => $opts{tiers},
        models => $opts{models},
    );

    my %counts = map { $_ => 0 } qw(PASS FAIL MISSING NO_HASH);
    my ( @results, @errors );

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
            push @results, {
                status   => 'FAIL',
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
                && length( $f->{repo} // '' )
                && length( $res->{actual_sha256} // '' ) )
            {
                my $xv = $sources->cross_verify_hash(
                    $f->{repo},
                    $f->{rel_path},
                    $res->{actual_sha256},
                    $verify_sources,
                );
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

=head1 NAME

AI::SaveTheModels::Integrity::Auditor - Online and air-gapped deep SHA256 bit-rot auditor

=head1 DESCRIPTION

Audits local model weight archives by streaming every file through SHA256
(bypassing C<.verified_hashes.json>) against either live sources (Hugging Face
and/or C<theaidb.org> cross-verification) or air-gapped local JSON manifests
(with optional Ed25519 signature verification).

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

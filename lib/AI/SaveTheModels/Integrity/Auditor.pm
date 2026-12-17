package AI::SaveTheModels::Integrity::Auditor;
# ABSTRACT: Online (HF + TheAIDB) and air-gapped offline deep SHA256 bit-rot auditor

use v5.36;

# VERSION

use Moo;
use Feature::Compat::Try;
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
    my $model_id = $spec{model_id} // '';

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

    if ( defined $exp_size && $local_size != $exp_size ) {
        return {
            status        => 'FAIL',
            model_id      => $model_id,
            rel_path      => $rel,
            dest          => $dest,
            expected_size => $exp_size,
            actual_size   => $local_size,
            detail        => "size mismatch (local=$local_size expected=$exp_size)",
        };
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
    if ( defined $opts{public_key} && length $opts{public_key} ) {
        my $sig_ok = AI::SaveTheModels::Integrity::Manifest->verify_manifest_signature(
            $manifest_path,
            $opts{public_key},
            ( defined $opts{sig_path}  ? ( sig_path  => $opts{sig_path} )  : () ),
            ( defined $opts{signature} ? ( signature => $opts{signature} ) : () ),
        );
        die "ERROR: Offline manifest Ed25519 signature verification FAILED!\n"
          unless $sig_ok;
    }

    my $manifest = AI::SaveTheModels::Integrity::Manifest->load_manifest($manifest_path);
    my %counts   = map { $_ => 0 } qw(PASS FAIL MISSING NO_HASH);
    my @results;

    for my $f ( @{ $manifest->{files} } ) {
        my $rel  = $f->{rel_path};
        my $dest = rel_to_local( $models_dir, $rel );
        my $res  = $self->_audit_local_file(
            dest     => $dest,
            rel_path => $rel,
            model_id => $f->{model_id} // '',
            size     => $f->{size},
            sha256   => $f->{sha256} // '',
        );
        $counts{ $res->{status} }++;
        push @results, $res;
    }

    return {
        mode    => 'offline',
        ok      => ( $counts{FAIL} == 0 && $counts{MISSING} == 0 ) ? 1 : 0,
        counts  => \%counts,
        results => \@results,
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

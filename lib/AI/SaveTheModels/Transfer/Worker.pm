package AI::SaveTheModels::Transfer::Worker;
# ABSTRACT: Two-round atomic .part staging, verification, and promotion worker

use v5.36;

# VERSION

use Moo;
use POSIX qw(isfinite);
use Scalar::Util qw(looks_like_number);
use Time::HiRes qw(sleep);
use Types::Standard qw(Bool Int);

use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Security qw(
  assert_not_symlink
  atomic_replace
  file_size_nosymlink
);
use AI::SaveTheModels::Types qw(FiniteNonNegNum);

has verify => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 1 },
);

has retries => (
    is      => 'ro',
    isa     => Int,
    default => sub { 5 },
    # Security invariant (SEC-16): Reject NaN/Inf/refs in retries and backoff_base.
    coerce  => sub {
        return 5 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        return $v < 1 ? 1 : $v;
    },
);

has backoff_base => (
    is      => 'ro',
    isa     => FiniteNonNegNum,
    default => sub { 5 },
);

sub check_existing ( $self, $item, $ledger = undef ) {
    my $dest = $item->dest;
    assert_not_symlink($dest);
    my $existing_sz = file_size_nosymlink($dest);
    return { skip => 0 } unless defined $existing_sz;

    my $exp_sz  = $item->size;
    my $exp_sha = $item->sha256;

    if ( $self->verify && length($exp_sha) == 64 ) {
        if ( defined $ledger && $ledger->is_cached_verified( $dest, $exp_sha ) ) {
            return { skip => 1, reason => 'cached-sha256', size => $existing_sz };
        }
        if ( !defined($exp_sz) || $existing_sz == $exp_sz ) {
            my $actual = AI::SaveTheModels::Integrity::Ledger->sha256_file($dest);
            if ( $actual eq $exp_sha ) {
                $ledger->record( $dest, $exp_sha ) if defined $ledger;
                return { skip => 1, reason => 'verified-sha256', size => $existing_sz };
            }
        }
        # Existing file is corrupted or truncated: remove so fresh download can replace it
        unlink $dest;
        $ledger->forget($dest) if defined $ledger;
        return { skip => 0, removed_corrupt => 1 };
    }

    if ( defined($exp_sz) && $existing_sz == $exp_sz ) {
        return { skip => 1, reason => 'size-match', size => $existing_sz };
    }
    if ( !defined($exp_sz) && $existing_sz > 0 ) {
        return { skip => 1, reason => 'exists', size => $existing_sz };
    }

    return { skip => 0 };
}

sub verify_and_promote ( $self, $item, $part_path, $ledger = undef ) {
    my $dest = $item->dest;
    assert_not_symlink($dest);
    assert_not_symlink($part_path);

    my $actual_sz = file_size_nosymlink($part_path);
    return { ok => 0, corrupt => 1, error => "staged part file missing '$part_path'" }
      unless defined $actual_sz;

    my $exp_sz = $item->size;
    if ( defined($exp_sz) && $actual_sz != $exp_sz ) {
        return {
            ok      => 0,
            corrupt => 1,
            error   => "size mismatch (got=$actual_sz expected=$exp_sz)",
        };
    }

    my $exp_sha  = $item->sha256;
    my $verified = 0;
    if ( $self->verify && length($exp_sha) == 64 ) {
        my $actual_sha = AI::SaveTheModels::Integrity::Ledger->sha256_file($part_path);
        if ( $actual_sha ne $exp_sha ) {
            return {
                ok      => 0,
                corrupt => 1,
                error   => "SHA256 mismatch (got=$actual_sha expected=$exp_sha)",
            };
        }
        $verified = 1;
    }

    if ( !atomic_replace( $part_path, $dest ) ) {
        return { ok => 0, corrupt => 0, error => "atomic_replace failed: $!" };
    }

    if ( $verified && defined $ledger ) {
        $ledger->record( $dest, $exp_sha );
    }

    return {
        ok       => 1,
        verified => $verified,
        size     => $actual_sz,
    };
}

sub process_item ( $self, $item, $downloader, $ledger = undef, %opts ) {
    my $chk = $self->check_existing( $item, $ledger );
    if ( $chk->{skip} ) {
        return {
            ok      => 1,
            skipped => $chk->{reason},
            size    => $chk->{size},
            item    => $item,
        };
    }

    my $part = $item->part_path;
    assert_not_symlink($part);
    my $had_part_before = ( ( file_size_nosymlink($part) // 0 ) > 0 ) ? 1 : 0;

    my $max_rounds = $had_part_before ? 2 : 1;
    my $last_err   = '';

    for my $round ( 1 .. $max_rounds ) {
        if ( $round == 2 ) {
            unlink $part if -f $part;
        }

        my $dl_ok = 0;
        for my $attempt ( 1 .. $self->retries ) {
            my $res = $downloader->download_file(
                $item->url,
                $part,
                resume   => ( $round == 1 ? 1 : 0 ),
                on_chunk => $opts{on_chunk},
            );

            if ( $res->{ok} ) {
                $dl_ok = 1;
                last;
            }

            $last_err = $res->{error} // 'download failed';
            if ( $res->{reset_range} ) {
                unlink $part if -f $part;
            }

            if ( $attempt < $self->retries && $self->backoff_base > 0 ) {
                my $delay = $self->backoff_base * ( 2**( $attempt - 1 ) );
                $delay = 60 if $delay > 60;
                sleep($delay);
            }
        }

        next unless $dl_ok;

        my $vp = $self->verify_and_promote( $item, $part, $ledger );
        if ( $vp->{ok} ) {
            return {
                ok       => 1,
                skipped  => '',
                verified => $vp->{verified},
                size     => $vp->{size},
                rounds   => $round,
                item     => $item,
            };
        }

        $last_err = $vp->{error};
        unlink $part if $vp->{corrupt} && -f $part;
        last unless $vp->{corrupt} && $round < $max_rounds;
    }

    return {
        ok    => 0,
        error => $last_err || 'transfer failed',
        item  => $item,
    };
}

=head1 NAME

AI::SaveTheModels::Transfer::Worker - Atomic two-round .part download and verification state machine

=head1 DESCRIPTION

Implements per-file pre-check against L<AI::SaveTheModels::Integrity::Ledger>,
resumable C<.part> staging with HTTP 416 range resets and exponential backoff,
exact byte-length and SHA256 verification, Round-2 clean re-download on
corrupted partial files, and atomic promotion into the final destination.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

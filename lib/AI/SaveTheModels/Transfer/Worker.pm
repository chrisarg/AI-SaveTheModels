package AI::SaveTheModels::Transfer::Worker;
# ABSTRACT: Two-round atomic .part staging, verification, and promotion worker

use v5.36;

# VERSION

use Moo;
use POSIX           qw(isfinite);
use Scalar::Util    qw(looks_like_number);
use Time::HiRes     qw(sleep);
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
    default => sub {1},
);

has retries => (
    is      => 'ro',
    isa     => Int,
    default => sub {5},
    # Security invariant (SEC-16): Reject NaN/Inf/refs in retries and backoff_base.
    coerce => sub {
        return 5 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        return $v < 1 ? 1 : $v;
    },
);

has backoff_base => (
    is      => 'ro',
    isa     => FiniteNonNegNum,
    default => sub {5},
);

=for protocol
Two-round atomic transfer state machine: `check_existing` first attempts a
fast-skip via `Integrity::Ledger` or a direct SHA256 check, deleting any
corrupt/truncated destination file before downloading. If a non-empty `.part`
file already exists, `process_item` permits up to two rounds: Round 1 resumes
from the existing offset (`resume => 1`), resetting `.part` if the downloader
signals `reset_range => 1` (HTTP 416) and backing off exponentially (capped at
60 s) between retries. If Round 1 completes download but fails size or SHA256
verification (`corrupt => 1`), Round 2 unlinks the poisoned `.part` file and
performs a clean download (`resume => 0`). Promotion uses `atomic_replace` only
after symlink guards and verification pass.

=cut

#-----------------------------------------------------------------------------
# Purpose : Determine whether an existing destination file satisfies size and
#           SHA256 constraints or must be removed and re-downloaded.
# Args    : $self   - AI::SaveTheModels::Transfer::Worker instance.
#           $item   - AI::SaveTheModels::Transfer::QueueItem object.
#           $ledger - Optional Integrity::Ledger instance.
# Returns : HashRef with skip => 1 (reason, size) when valid, or skip => 0
#           (with removed_corrupt => 1 if a corrupt file was unlinked).
# Throws  : Dies via assert_not_symlink if dest is a symlink, or on I/O errors
#           during SHA256 hashing.
#-----------------------------------------------------------------------------
sub check_existing ( $self, $item, $ledger = undef ) {
    my $dest = $item->dest;
    assert_not_symlink($dest);
    my $existing_sz = file_size_nosymlink($dest);
    return { skip => 0 } unless defined $existing_sz;

    my $exp_sz  = $item->size;
    my $exp_sha = $item->sha256;

    # Phase 1: When verification and a 64-hex digest exist, check ledger then disk.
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
        # DEFENSIVE: Unlink corrupt/truncated destination so download starts clean.
        unlink $dest;
        $ledger->forget($dest) if defined $ledger;
        return { skip => 0, removed_corrupt => 1 };
    }

    # Phase 2: Without SHA256 verification, fall back to size/existence checks.
    if ( defined($exp_sz) && $existing_sz == $exp_sz ) {
        return { skip => 1, reason => 'size-match', size => $existing_sz };
    }
    if ( !defined($exp_sz) && $existing_sz > 0 ) {
        return { skip => 1, reason => 'exists', size => $existing_sz };
    }

    return { skip => 0 };
}

#-----------------------------------------------------------------------------
# Purpose : Validate a staged .part file's size and SHA256 digest, then
#           atomically promote it to dest and update the ledger.
# Args    : $self      - AI::SaveTheModels::Transfer::Worker instance.
#           $item      - AI::SaveTheModels::Transfer::QueueItem object.
#           $part_path - Staged .part file path.
#           $ledger    - Optional Integrity::Ledger instance.
# Returns : HashRef with ok => 1 (verified, size) on success, or ok => 0 with
#           corrupt (Bool) and error diagnostic on failure.
# Throws  : Dies via assert_not_symlink if dest or part_path is a symlink, or
#           on hashing I/O errors.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Execute the full check/download/verify/promote cycle for one item,
#           including retries, backoff, and Round-2 clean re-download.
# Args    : $self       - AI::SaveTheModels::Transfer::Worker instance.
#           $item       - AI::SaveTheModels::Transfer::QueueItem object.
#           $downloader - Object implementing download_file().
#           $ledger     - Optional Integrity::Ledger instance.
#           %opts       - Optional named arguments (on_chunk => CodeRef).
# Returns : HashRef with ok => 1 (skipped, verified, size, rounds, item) on
#           success, or ok => 0 (error, item) on failure.
# Throws  : Dies via assert_not_symlink if dest or .part is a symlink.
#-----------------------------------------------------------------------------
sub process_item ( $self, $item, $downloader, $ledger = undef, %opts ) {
    # Phase 1: Fast-skip if destination already passes integrity checks.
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

    # Phase 2: Attempt resumed download (Round 1) and optional clean retry (Round 2).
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
                $delay = 60 if $delay > 60;    # Cap per-attempt backoff at 60s
                sleep($delay);
            }
        }

        next unless $dl_ok;

        # Phase 3: Verify staged artifact and promote atomically on success.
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

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Transfer::Worker - Atomic two-round .part download and verification state machine

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Transfer::Worker>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Transfer::Worker;

    my $worker = AI::SaveTheModels::Transfer::Worker->new(
        verify       => 1,
        retries      => 5,
        backoff_base => 5,
    );

    my $res = $worker->process_item(
        $queue_item,
        $downloader,
        $ledger,
        on_chunk => sub ($bytes) { ... },
    );

    die "Transfer failed: $res->{error}\n" unless $res->{ok};

=head1 DESCRIPTION

C<AI::SaveTheModels::Transfer::Worker> implements the per-file transfer state
machine used by L<AI::SaveTheModels::Transfer::Pool>:

=over 4

=item 1.

Pre-checks any existing destination file against
L<AI::SaveTheModels::Integrity::Ledger> or direct SHA256 hashing, unlinking
corrupt/truncated copies before downloading.

=item 2.

Streams into a C<.part> staging file with HTTP 416 range resets and capped
exponential backoff (maximum 60 seconds per retry).

=item 3.

Verifies exact byte length and SHA256 digest (when C<verify> is enabled and a
64-hex digest is supplied), triggering a clean Round-2 re-download
(C<< resume => 0 >>) if a pre-existing C<.part> file produced corrupt data.

=item 4.

Promotes the verified C<.part> file into its final destination via
L<AI::SaveTheModels::Security/atomic_replace> and records the digest in the
ledger.

=back

=head1 ATTRIBUTES

=over 4

=item C<verify>

Boolean enabling SHA256 verification and ledger caching (default C<1>).

=item C<retries>

Maximum download attempts per round (default C<5>, minimum C<1>). Coercion
rejects C<NaN>, C<Inf>, C<-Inf>, and references.

=item C<backoff_base>

Base delay in seconds for exponential retry backoff (default C<5>, validated
via C<FiniteNonNegNum>).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $worker->check_existing( $item, $ledger = undef ) >>

Checks whether C<< $item->dest >> already satisfies size and SHA256
expectations. Returns a hashref with C<< skip => 1 >> (plus C<reason> and
C<size>) when safe to skip, or C<< skip => 0 >> (plus C<< removed_corrupt => 1 >>
if a corrupt destination file was unlinked).

=item C<< $worker->verify_and_promote( $item, $part_path, $ledger = undef ) >>

Validates C<$part_path> against expected size and SHA256 digest, promotes it
atomically to C<< $item->dest >>, and records the verified digest in
C<$ledger>. Returns a hashref with C<ok>, C<verified>/C<corrupt>, C<size>, or
C<error>.

=item C<< $worker->process_item( $item, $downloader, $ledger = undef, %opts ) >>

Runs the complete check/download/verify/promote workflow with optional
C<< on_chunk => $coderef >> progress callback. Returns a hashref with C<ok>,
C<skipped>, C<verified>, C<size>, C<rounds>, and C<item> on success, or
C<ok =E<gt> 0>, C<error>, and C<item> on failure.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing symlink ...>

Thrown by L<AI::SaveTheModels::Security/assert_not_symlink> when C<dest> or
C<.part> is a symbolic link.

=item C<staged part file missing 'E<lt>partE<gt>'> / C<size mismatch ...> / C<SHA256 mismatch ...>

Returned in C<< $res->{error} >> with C<< corrupt => 1 >> from
C<verify_and_promote>.

=item C<atomic_replace failed: E<lt>errnoE<gt>>

Returned in C<< $res->{error} >> with C<< corrupt => 0 >> when moving the
verified C<.part> file into place fails.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<POSIX>, L<Scalar::Util>, L<Time::HiRes>.

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Integrity::Ledger>,
L<AI::SaveTheModels::Security>, L<AI::SaveTheModels::Types>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

If C<backoff_base> is positive, C<process_item> sleeps synchronously between
retry attempts and does not inspect signal flags directly during the sleep.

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

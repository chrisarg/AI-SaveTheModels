package AI::SaveTheModels::Transfer::Pool;
# ABSTRACT: Cross-platform Proc::Background parallel transfer pool supervisor

use v5.36;

# VERSION

use Moo;
use Digest::SHA    ();
use File::Basename qw(basename);
use File::Path     qw(remove_tree);
use File::Spec;
use POSIX           qw(isfinite);
use Scalar::Util    qw(looks_like_number);
use Time::HiRes     qw(sleep time);
use Types::Standard qw(Bool ConsumerOf InstanceOf Int Maybe Str);

use AI::SaveTheModels::Downloader::Curl;
use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Platform qw(is_win with_locks);
use AI::SaveTheModels::Security qw(
  assert_not_symlink
  atomic_replace
  create_private_tempdir
  file_size_nosymlink
  sanitize_print
  sysopen_nosymlink_ro
);
use AI::SaveTheModels::Transfer::QueueItem;
use AI::SaveTheModels::Transfer::Worker;
use AI::SaveTheModels::Types qw(FiniteNonNegNum);
use AI::SaveTheModels::UI::Progress;

my $VERIFY_CHUNK_BYTES = 8 * 1024 * 1024;
my $WIN_MAX_WORKERS    = 32;

has models_dir => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has parallel => (
    is      => 'ro',
    isa     => Int,
    default => sub {1},
    # Security invariant (SEC-16): Guard numeric coercions against NaN/Inf/refs.
    coerce => sub {
        return 1 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        $v = 1                if $v < 1;
        $v = $WIN_MAX_WORKERS if is_win() && $v > $WIN_MAX_WORKERS;
        return $v;
    },
);

has verify => (
    is      => 'ro',
    isa     => Bool,
    default => sub {1},
);

has retries => (
    is      => 'ro',
    isa     => Int,
    default => sub {5},
    coerce  => sub {
        return 5 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        return $v < 1 ? 1 : $v;
    },
);

has retry_passes => (
    is      => 'ro',
    isa     => Int,
    default => sub {2},
    coerce  => sub {
        return 2 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        return $v < 0 ? 0 : $v;
    },
);

has retry_wait => (
    is      => 'ro',
    isa     => FiniteNonNegNum,
    default => sub {30},
    coerce  => sub {
        return 30 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        return $_[0] < 0 ? 0 : $_[0];
    },
);

has backoff_base => (
    is      => 'ro',
    isa     => FiniteNonNegNum,
    default => sub {5},
);

has timeout => (
    is      => 'ro',
    isa     => Int,
    default => sub {120},
    coerce  => sub {
        return 120 unless defined $_[0];
        return $_[0] if ref( $_[0] ) || !looks_like_number( $_[0] ) || !isfinite( $_[0] );
        my $v = int( $_[0] );
        return $v < 10 ? 10 : $v;
    },
);

has fail_fast => (
    is      => 'ro',
    isa     => Bool,
    default => sub {0},
);

has progress_enabled => (
    is      => 'ro',
    isa     => Maybe [Bool],
    default => sub {undef},
);

has quiet => (
    is      => 'ro',
    isa     => Bool,
    default => sub {0},
);

has downloader => (
    is      => 'lazy',
    isa     => ConsumerOf ['AI::SaveTheModels::Role::Downloader'],
    builder => '_build_downloader',
);

has ledger => (
    is      => 'lazy',
    isa     => InstanceOf ['AI::SaveTheModels::Integrity::Ledger'],
    builder => '_build_ledger',
);

has worker => (
    is      => 'lazy',
    isa     => InstanceOf ['AI::SaveTheModels::Transfer::Worker'],
    builder => '_build_worker',
);

has _cfg_dir => (
    is      => 'rw',
    isa     => Maybe [Str],
    default => sub {undef},
);

=for concurrency
`Transfer::Pool` coordinates up to `parallel` concurrent downloads (capped at
32 on Win32 because `Proc::Background` / Win32 process handle waits degrade
above that limit) inside a PID-reentrant `.stm.lock`. Rather than spawning
separate threads or blocking the event loop while hashing multi-gigabyte
weights, finished `.part` files transition into a `VERIFY` state and hash
incrementally at 8 MiB per poll tick (`$VERIFY_CHUNK_BYTES`) via `sysread` on
an `O_NOFOLLOW` descriptor, always closing the handle before rename/unlink on
Windows. Private `curl` config temp directories (`_cfg_dir`) are created lazily
only after probing `curl` availability, cleaned on empty queues/completion,
and torn down safely inside `DESTROY` with localized error globals. Signal
handlers (`INT`, `TERM`, `HUP`, `BREAK`) localize `$!` and `$^E` and flip a
shared `$stop_sig` flag for cooperative process termination and ledger flush.

=cut

# Lazy builder instantiating the per-directory verification ledger.
sub _build_ledger ($self) {
    my $path = File::Spec->catfile( $self->models_dir, '.verified_hashes.json' );
    return AI::SaveTheModels::Integrity::Ledger->new( ledger_path => $path );
}

# Lazy builder instantiating the per-item transfer state-machine worker.
sub _build_worker ($self) {
    return AI::SaveTheModels::Transfer::Worker->new(
        verify       => $self->verify,
        retries      => $self->retries,
        backoff_base => $self->backoff_base,
    );
}

#-----------------------------------------------------------------------------
# Purpose : Remove the lazy private curl config temp directory if present.
# Args    : $self - AI::SaveTheModels::Transfer::Pool instance.
# Returns : Undef (clears _cfg_dir attribute).
# Throws  : None (only removes non-symlink directories with safe => 1).
#-----------------------------------------------------------------------------
sub _cleanup_cfg_dir ($self) {
    my $dir = $self->_cfg_dir;
    return unless defined $dir && length $dir;
    if ( !-l $dir && -d $dir ) {
        remove_tree( $dir, { safe => 1 } );
    }
    $self->_cfg_dir(undef);
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Ensure any lazily allocated private temp directory is cleaned up.
# Args    : $self - AI::SaveTheModels::Transfer::Pool instance.
# Returns : Undef.
# Throws  : None (traps cleanup errors and preserves $!, $?, $@, $^E).
#-----------------------------------------------------------------------------
sub DESTROY ($self) {
    # Security invariant (SEC-17): Preserve error globals during destructor cleanup of _cfg_dir.
    local ( $!, $?, $@, $^E );
    eval { $self->_cleanup_cfg_dir };
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Select curl downloader (with private cfg_dir) or HTTPTiny fallback.
# Args    : $self - AI::SaveTheModels::Transfer::Pool instance.
# Returns : Object consuming AI::SaveTheModels::Role::Downloader.
# Throws  : Propagates temp directory creation errors if curl is available.
#-----------------------------------------------------------------------------
sub _build_downloader ($self) {
    # Security invariant (SEC-17): Check curl availability before creating a private temp dir
    # so fallback to HTTPTiny never leaks /tmp/stm-curl-* directories.
    my $probe = AI::SaveTheModels::Downloader::Curl->new( timeout => $self->timeout );
    if ( $probe->check_available ) {
        my $cfg_dir = create_private_tempdir('stm-curl-XXXXXXXX');
        $self->_cfg_dir($cfg_dir);
        return AI::SaveTheModels::Downloader::Curl->new(
            timeout => $self->timeout,
            cfg_dir => $cfg_dir,
        );
    }
    return AI::SaveTheModels::Downloader::HTTPTiny->new;
}

#-----------------------------------------------------------------------------
# Purpose : Coerce raw queue entries into QueueItem objects, deduplicate
#           identical jobs, and reject exact or case-folded collisions.
# Args    : $self      - AI::SaveTheModels::Transfer::Pool instance.
#           $raw_items - ArrayRef of QueueItem objects or constructor HashRefs.
# Returns : ArrayRef of unique AI::SaveTheModels::Transfer::QueueItem objects.
# Throws  : Dies on conflicting exact or case-folded destination collisions.
#-----------------------------------------------------------------------------
sub _normalize_queue ( $self, $raw_items ) {
    my ( %seen_exact, %seen_folded, @queue );
    for my $raw (@$raw_items) {
        my $item
          = ref($raw) eq 'HASH'
          ? AI::SaveTheModels::Transfer::QueueItem->new(%$raw)
          : $raw;

        # Security invariant (SEC-14): Detect exact and case-folded destination collisions
        # across workers (protecting Windows/macOS filesystems and conflicting duplicates).
        ( my $exact = File::Spec->canonpath( $item->dest ) ) =~ s{\\}{/}g;
        my $folded = lc($exact);

        if ( my $prev = $seen_exact{$exact} // $seen_folded{$folded} ) {
            my $prev_exact = $seen_exact{$exact};
            if (   defined $prev_exact
                && $prev->url eq $item->url
                && lc( $prev->sha256 // '' ) eq lc( $item->sha256 // '' ) )
            {
                next;
            }
            die "ERROR: Conflicting queue destination collision for '"
              . sanitize_print( $item->dest )
              . "' (conflicts with '"
              . sanitize_print( $prev->dest ) . "': "
              . sanitize_print( $item->url ) . ' vs '
              . sanitize_print( $prev->url ) . ").\n";
        }
        $seen_exact{$exact}   = $item;
        $seen_folded{$folded} = $item;
        push @queue, $item;
    }
    return \@queue;
}

#-----------------------------------------------------------------------------
# Purpose : Tear down all active worker slots, closing handles and processes.
# Args    : $active_ref - HashRef mapping slot numbers to active worker state.
# Returns : Undef (empties %$active_ref).
# Throws  : None (traps Proc::Background::die exceptions).
#-----------------------------------------------------------------------------
sub _terminate_active ($active_ref) {
    for my $slot ( keys %$active_ref ) {
        my $w = delete $active_ref->{$slot};
        if ( my $vfh = delete $w->{verify_fh} ) {
            close($vfh);
        }
        if ( $w->{proc} && $w->{proc}->alive ) {
            eval { $w->{proc}->die };
        }
        $w->{cleanup}->() if $w->{cleanup};
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Advance non-blocking SHA256 verification by one 8 MiB chunk and
#           promote the .part file atomically once verified at EOF.
# Args    : $self   - AI::SaveTheModels::Transfer::Pool instance.
#           $w      - Active worker state HashRef (verify_fh, sha, job, ...).
#           $ledger - Optional Integrity::Ledger to record verified digest.
# Returns : HashRef with done => 0 (hashed => bytes) while streaming, or
#           done => 1 with ok, verified/corrupt, size, or error at completion.
# Throws  : Dies via assert_not_symlink if part/dest became a symlink.
#-----------------------------------------------------------------------------
sub _step_incremental_verify ( $self, $w, $ledger ) {
    my $vfh = $w->{verify_fh};
    my $n   = sysread( $vfh, my $buf, $VERIFY_CHUNK_BYTES );

    if ( defined($n) && $n > 0 ) {
        $w->{sha}->add($buf);
        $w->{hashed_bytes} += $n;
        return { done => 0, hashed => $w->{hashed_bytes} };
    }

    # DEFENSIVE: Always close verify_fh before rename/unlink (Win32 sharing lock).
    my $read_err = !defined($n) ? "$!" : '';
    close( delete $w->{verify_fh} );

    my $item = $w->{job}{item};
    my $part = $item->part_path;
    my $dest = $item->dest;

    if ( length $read_err ) {
        return {
            done    => 1,
            ok      => 0,
            corrupt => 0,
            error   => "read error during SHA256 verify: $read_err"
        };
    }
    if ( $w->{hashed_bytes} != $w->{total_size} ) {
        return {
            done    => 1,
            ok      => 0,
            corrupt => 1,
            error   =>
              "size changed during SHA256 verify (hashed=$w->{hashed_bytes} expected=$w->{total_size})",
        };
    }

    my $actual_sha = lc( $w->{sha}->hexdigest );
    my $exp_sha    = $item->sha256;
    if ( $actual_sha ne $exp_sha ) {
        return {
            done    => 1,
            ok      => 0,
            corrupt => 1,
            error   => "SHA256 mismatch (got=$actual_sha expected=$exp_sha)",
        };
    }

    assert_not_symlink($dest);
    assert_not_symlink($part);
    if ( !atomic_replace( $part, $dest ) ) {
        return { done => 1, ok => 0, corrupt => 0, error => "atomic_replace failed: $!" };
    }

    $ledger->record( $dest, $exp_sha ) if defined $ledger;
    return {
        done     => 1,
        ok       => 1,
        verified => 1,
        size     => $w->{total_size},
    };
}

#-----------------------------------------------------------------------------
# Purpose : Drive concurrent Proc::Background downloads and incremental SHA256
#           verification across up to max_workers slots.
# Args    : $self         - AI::SaveTheModels::Transfer::Pool instance.
#           $queue        - ArrayRef of QueueItem objects.
#           $max_workers  - Maximum concurrent worker slots.
#           $label        - Progress dashboard batch label.
#           $stop_sig_ref - ScalarRef populated by %SIG handlers to cancel.
# Returns : Two-element list ($succeeded_ref, $failed_ref).
# Throws  : Re-throws unexpected exceptions after terminating active workers,
#           clearing the dashboard, and flushing the ledger.
#-----------------------------------------------------------------------------
sub _run_batch_async ( $self, $queue, $max_workers, $label, $stop_sig_ref ) {
    my $dl     = $self->downloader;
    my $ledger = $self->ledger;
    my $worker = $self->worker;

    # Phase 1: Pre-check existing files and build pending job queue.
    my $total_bytes = 0;
    $total_bytes += ( $_->size // 0 ) for @$queue;

    my $ui = AI::SaveTheModels::UI::Progress->new(
        label       => $label,
        quiet       => $self->quiet,
        total_files => scalar(@$queue),
        total_bytes => $total_bytes,
        ( defined $self->progress_enabled ? ( enabled => $self->progress_enabled ) : () ),
    );

    my @pending;
    my @succeeded;
    my @failed;

    for my $item (@$queue) {
        last if length $$stop_sig_ref;
        my $chk = $worker->check_existing( $item, $ledger );
        if ( $chk->{skip} ) {
            $ui->done_files( $ui->done_files + 1 );
            $ui->done_bytes( $ui->done_bytes + ( $chk->{size} // 0 ) );
            $ui->log_event(
                sprintf(
                    '==> [SKIP %s] %s/%s (%s)',
                    $chk->{reason},          $item->model_id,
                    basename( $item->dest ), $ui->fmt_size( $chk->{size} // 0 )
                )
            );
            push @succeeded, { item => $item, skipped => $chk->{reason}, size => $chk->{size} };
            next;
        }
        my $had_part = ( ( file_size_nosymlink( $item->part_path ) // 0 ) > 0 ) ? 1 : 0;
        push @pending,
          { item        => $item,
            round       => 1,
            max_rounds  => $had_part ? 2 : 1,
            attempt     => 1,
            next_try_at => 0,
            last_error  => '',
          };
    }

    # Phase 2: Event loop spawning workers, reaping exits, and stepping SHA256.
    my @free_slots = ( 1 .. $max_workers );
    my %active;
    my $last_render = 0;

    eval {
        while ( @pending || %active ) {
            if ( length $$stop_sig_ref ) {
                _terminate_active( \%active );
                $ui->clear_dashboard;
                $ledger->flush;
                last;
            }

            my $now = time();

            # Spawn ready pending items into free worker slots
            my @still_waiting;
            while (@pending
                && @free_slots
                && !( $self->fail_fast && @failed )
                && !length($$stop_sig_ref) )
            {
                my $job = shift @pending;
                if ( $job->{next_try_at} > $now ) {
                    push @still_waiting, $job;
                    next;
                }
                my $slot = shift @free_slots;
                my $item = $job->{item};
                my $part = $item->part_path;
                assert_not_symlink($part);
                unlink $part if $job->{round} == 2 && $job->{attempt} == 1 && -f $part;

                my $spawned = eval {
                    $dl->spawn_download(
                        $item->url,
                        $part,
                        resume  => ( $job->{round} == 1 ? 1 : 0 ),
                        timeout => $self->timeout,
                    );
                };
                if ( !$spawned || $@ ) {
                    my $err = $@ || 'spawn failed';
                    chomp $err;
                    push @free_slots, $slot;
                    @free_slots = sort { $a <=> $b } @free_slots;
                    $job->{last_error} = $err;
                    $ui->done_files( $ui->done_files + 1 );
                    $ui->fail_count( $ui->fail_count + 1 );
                    $ui->log_event( '!!  [FAIL] ' . $item->dest . ": $err", 1 );
                    push @failed, { item => $item, error => $err };
                    next;
                }

                $active{$slot} = {
                    slot    => $slot,
                    state   => 'DL',
                    job     => $job,
                    proc    => $spawned->{proc},
                    cleanup => $spawned->{cleanup},
                };
                $ui->set_slot( $slot, $item, 'DL' );
            }
            unshift @pending, @still_waiting if @still_waiting;

            # Poll active Proc::Background downloads and incremental SHA256 verifiers
            my $reaped        = 0;
            my $verifying_any = 0;

            for my $slot ( sort { $a <=> $b } keys %active ) {
                last if length $$stop_sig_ref;
                my $w    = $active{$slot};
                my $job  = $w->{job};
                my $item = $job->{item};
                my $part = $item->part_path;

                if ( $w->{state} eq 'DL' ) {
                    if ( $w->{proc}->alive ) {
                        my $cur = file_size_nosymlink($part) // 0;
                        $ui->update_slot( $slot, $cur, 'DL' );
                        next;
                    }

                    my $wait_status = $w->{proc}->wait;
                    ( delete $w->{cleanup} )->() if $w->{cleanup};
                    delete $w->{proc};

                    my $cls
                      = $dl->can('classify_exit')
                      ? $dl->classify_exit($wait_status)
                      : {
                        ok          => ( $wait_status == 0 ? 1 : 0 ),
                        exit_code   => ( $wait_status >> 8 ),             # POSIX exit code
                        reset_range => 0,
                        error       => 'exit ' . ( $wait_status >> 8 ),
                      };

                    if ( !$cls->{ok} ) {
                        $reaped++;
                        delete $active{$slot};
                        $ui->clear_slot($slot);
                        @free_slots = sort { $a <=> $b } ( @free_slots, $slot );

                        $job->{last_error} = $cls->{error};
                        unlink $part if $cls->{reset_range} && -f $part;
                        if ( $job->{attempt} < $self->retries ) {
                            my $delay = $self->backoff_base * ( 2**( $job->{attempt} - 1 ) );
                            $delay = 60 if $delay > 60;
                            $job->{attempt}++;
                            $job->{next_try_at} = time() + $delay;
                            push @pending, $job;
                            next;
                        }

                        $ui->done_files( $ui->done_files + 1 );
                        $ui->fail_count( $ui->fail_count + 1 );
                        $ui->log_event(
                            sprintf(
                                '!!  [FAIL] %s: %s',
                                $item->dest, sanitize_print( $job->{last_error} )
                            ),
                            1
                        );
                        push @failed, { item => $item, error => $job->{last_error} };
                        next;
                    }

             # Download succeeded: validate byte length and transition to VERIFY or promote directly
                    assert_not_symlink( $item->dest );
                    assert_not_symlink($part);
                    my $actual_sz = file_size_nosymlink($part);
                    my $exp_sz    = $item->size;

                    if ( !defined($actual_sz) || ( defined($exp_sz) && $actual_sz != $exp_sz ) ) {
                        $reaped++;
                        delete $active{$slot};
                        $ui->clear_slot($slot);
                        @free_slots = sort { $a <=> $b } ( @free_slots, $slot );

                        $job->{last_error}
                          = !defined($actual_sz)
                          ? "staged part file missing '$part'"
                          : "size mismatch (got=$actual_sz expected=$exp_sz)";
                        unlink $part if -f $part;
                        if ( $job->{round} < $job->{max_rounds} ) {
                            $job->{round}++;
                            $job->{attempt}     = 1;
                            $job->{next_try_at} = 0;
                            push @pending, $job;
                            next;
                        }
                        $ui->done_files( $ui->done_files + 1 );
                        $ui->fail_count( $ui->fail_count + 1 );
                        $ui->log_event(
                            sprintf( '!!  [FAIL] %s: %s', $item->dest, $job->{last_error} ), 1 );
                        push @failed, { item => $item, error => $job->{last_error} };
                        next;
                    }

                    if ( $self->verify && length( $item->sha256 ) == 64 ) {
                       # Security invariant (SEC-11): Open .part file via O_NOFOLLOW before hashing.
                        my $vfh = eval { sysopen_nosymlink_ro($part) };
                        if ($vfh) {
                            $w->{state}        = 'VERIFY';
                            $w->{verify_fh}    = $vfh;
                            $w->{sha}          = Digest::SHA->new(256);
                            $w->{hashed_bytes} = 0;
                            $w->{total_size}   = $actual_sz;
                            $ui->update_slot( $slot, 0, 'VERIFY' );
                            # Fall through to run the first chunk immediately on this tick
                        }
                        else {
                            my $open_err = $@ || "$!";
                            chomp $open_err;
                            $reaped++;
                            delete $active{$slot};
                            $ui->clear_slot($slot);
                            @free_slots = sort { $a <=> $b } ( @free_slots, $slot );
                            $job->{last_error} = "cannot open '$part' for SHA256 verify: $open_err";
                            $ui->done_files( $ui->done_files + 1 );
                            $ui->fail_count( $ui->fail_count + 1 );
                            $ui->log_event(
                                sprintf( '!!  [FAIL] %s: %s', $item->dest, $job->{last_error} ),
                                1 );
                            push @failed, { item => $item, error => $job->{last_error} };
                            next;
                        }
                    }
                    else {
                        $reaped++;
                        delete $active{$slot};
                        $ui->clear_slot($slot);
                        @free_slots = sort { $a <=> $b } ( @free_slots, $slot );

                        if ( atomic_replace( $part, $item->dest ) ) {
                            $ui->done_files( $ui->done_files + 1 );
                            $ui->done_bytes( $ui->done_bytes + $actual_sz );
                            $ui->log_event(
                                sprintf(
                                    '==> [DONE] %s/%s (%s)',
                                    $item->model_id, basename( $item->dest ),
                                    $ui->fmt_size($actual_sz)
                                )
                            );
                            push @succeeded, { item => $item, verified => 0, size => $actual_sz };
                        }
                        else {
                            $job->{last_error} = "atomic_replace failed: $!";
                            $ui->done_files( $ui->done_files + 1 );
                            $ui->fail_count( $ui->fail_count + 1 );
                            $ui->log_event(
                                sprintf( '!!  [FAIL] %s: %s', $item->dest, $job->{last_error} ),
                                1 );
                            push @failed, { item => $item, error => $job->{last_error} };
                        }
                        next;
                    }
                }

                if ( $w->{state} eq 'VERIFY' ) {
                    my $vres = $self->_step_incremental_verify( $w, $ledger );
                    if ( !$vres->{done} ) {
                        $verifying_any = 1;
                        $ui->update_slot( $slot, $vres->{hashed}, 'VERIFY' );
                        next;
                    }

                    $reaped++;
                    delete $active{$slot};
                    $ui->clear_slot($slot);
                    @free_slots = sort { $a <=> $b } ( @free_slots, $slot );

                    if ( $vres->{ok} ) {
                        $ui->done_files( $ui->done_files + 1 );
                        $ui->done_bytes( $ui->done_bytes + ( $vres->{size} // 0 ) );
                        $ui->log_event(
                            sprintf(
                                '==> [DONE+VERIFIED] %s/%s (%s)',
                                $item->model_id,
                                basename( $item->dest ),
                                $ui->fmt_size( $vres->{size} // 0 )
                            )
                        );
                        push @succeeded, { item => $item, verified => 1, size => $vres->{size} };
                        next;
                    }

                    $job->{last_error} = $vres->{error};
                    unlink $part if $vres->{corrupt} && -f $part;
                    if ( $vres->{corrupt} && $job->{round} < $job->{max_rounds} ) {
                        $job->{round}++;
                        $job->{attempt}     = 1;
                        $job->{next_try_at} = 0;
                        push @pending, $job;
                        next;
                    }

                    $ui->done_files( $ui->done_files + 1 );
                    $ui->fail_count( $ui->fail_count + 1 );
                    $ui->log_event(
                        sprintf(
                            '!!  [FAIL] %s: %s',
                            $item->dest, sanitize_print( $job->{last_error} )
                        ),
                        1
                    );
                    push @failed, { item => $item, error => $job->{last_error} };
                }
            }

            $ledger->flush_if_due(30);

            $now = time();
            if ( $ui->enabled && ( $reaped || ( $now - $last_render ) >= 0.25 ) ) {
                $ui->render;
                $last_render = $now;
            }

            last if $self->fail_fast && @failed && !%active;
            sleep(0.05)
              if ( %active || @pending ) && !$reaped && !$verifying_any && !length($$stop_sig_ref);
        }
        1;
    } or do {
        my $e = $@;
        _terminate_active( \%active );
        $ui->clear_dashboard;
        $ledger->flush;
        die $e;
    };

    # Phase 3: Final teardown, dashboard cleanup, and ledger persistence.
    _terminate_active( \%active );
    $ui->clear_dashboard;
    $ledger->flush;

    return ( \@succeeded, \@failed );
}

#-----------------------------------------------------------------------------
# Purpose : Execute a sequential batch using non-spawning downloaders such as
#           Downloader::HTTPTiny via Transfer::Worker->process_item.
# Args    : $self         - AI::SaveTheModels::Transfer::Pool instance.
#           $queue        - ArrayRef of QueueItem objects.
#           $label        - Progress dashboard batch label.
#           $stop_sig_ref - ScalarRef populated by %SIG handlers to cancel.
# Returns : Two-element list ($succeeded_ref, $failed_ref).
# Throws  : Propagates fatal errors from Worker or Ledger.
#-----------------------------------------------------------------------------
sub _run_batch_sync ( $self, $queue, $label, $stop_sig_ref ) {
    my $dl     = $self->downloader;
    my $ledger = $self->ledger;
    my $worker = $self->worker;

    my $total_bytes = 0;
    $total_bytes += ( $_->size // 0 ) for @$queue;

    my $ui = AI::SaveTheModels::UI::Progress->new(
        label       => $label,
        quiet       => $self->quiet,
        total_files => scalar(@$queue),
        total_bytes => $total_bytes,
        ( defined $self->progress_enabled ? ( enabled => $self->progress_enabled ) : () ),
    );

    my ( @succeeded, @failed );
    for my $item (@$queue) {
        last if length $$stop_sig_ref;
        $ui->set_slot( 1, $item, 'DL' );
        my $res = $worker->process_item(
            $item, $dl, $ledger,
            on_chunk => sub ($bytes) {
                $ui->update_slot( 1, $bytes, 'DL' );
            },
        );
        $ui->clear_slot(1);
        $ui->done_files( $ui->done_files + 1 );

        if ( $res->{ok} ) {
            $ui->done_bytes( $ui->done_bytes + ( $res->{size} // 0 ) );
            my $tag
              = $res->{skipped}
              ? "SKIP $res->{skipped}"
              : ( $res->{verified} ? 'DONE+VERIFIED' : 'DONE' );
            $ui->log_event(
                sprintf(
                    '==> [%s] %s/%s (%s)',
                    $tag,                    $item->model_id,
                    basename( $item->dest ), $ui->fmt_size( $res->{size} // 0 )
                )
            );
            push @succeeded, $res;
        }
        else {
            $ui->fail_count( $ui->fail_count + 1 );
            $ui->log_event(
                sprintf( '!!  [FAIL] %s: %s', $item->dest, sanitize_print( $res->{error} ) ), 1 );
            push @failed, { item => $item, error => $res->{error} };
            last if $self->fail_fast;
        }
        $ledger->flush_if_due(30);
    }

    $ui->clear_dashboard;
    $ledger->flush;
    return ( \@succeeded, \@failed );
}

#-----------------------------------------------------------------------------
# Purpose : Normalize the transfer queue, acquire .stm.lock, run the initial
#           batch plus cooldown retry passes, and clean up temp resources.
# Args    : $self      - AI::SaveTheModels::Transfer::Pool instance.
#           $raw_items - ArrayRef of QueueItem objects or HashRefs.
# Returns : HashRef summary with ok, succeeded, failed, interrupted, optional
#           signal, and exit_code (0 ok, 1 failure, 130 INT, 143 TERM/HUP).
# Throws  : Dies on queue destination collisions, lock errors, or unhandled
#           exceptions (after flushing ledger and cleaning _cfg_dir).
#-----------------------------------------------------------------------------
sub run ( $self, $raw_items ) {
    # Phase 1: Normalize queue and short-circuit cleanly when empty.
    my $queue = $self->_normalize_queue($raw_items);
    if ( !@$queue ) {
        $self->_cleanup_cfg_dir;
        return {
            ok          => 1,
            succeeded   => [],
            failed      => [],
            interrupted => 0,
            exit_code   => 0,
        };
    }

    my $lock_path = File::Spec->catfile( $self->models_dir, '.stm.lock' );

    # Phase 2: Execute under PID-reentrant lock with localized signal handlers.
    return with_locks(
        [$lock_path],
        sub {
            # Reload ledger inside lock so concurrent mutations are never overwritten
            $self->ledger->reload;

            my $stop_sig = '';
            # Security invariant (SEC-17): Localize $! and $^E inside %SIG handlers.
            local $SIG{INT}   = sub { local ( $!, $^E ); $stop_sig ||= 'INT'; };
            local $SIG{TERM}  = sub { local ( $!, $^E ); $stop_sig ||= 'TERM'; };
            local $SIG{HUP}   = sub { local ( $!, $^E ); $stop_sig ||= 'HUP'; };
            local $SIG{BREAK} = sub { local ( $!, $^E ); $stop_sig ||= 'BREAK'; }
              if exists $SIG{BREAK};

            my ( $all_ok, $cur_failed ) = ( [], [] );
            my $use_async = $self->downloader->can('spawn_download') ? 1 : 0;

            # Phase 3: Run primary batch and optional cooldown retry passes.
            eval {
                my ( $ok1, $fail1 )
                  = $use_async
                  ? $self->_run_batch_async( $queue, $self->parallel, 'Overall', \$stop_sig )
                  : $self->_run_batch_sync( $queue, 'Overall', \$stop_sig );

                push @$all_ok, @$ok1;
                $cur_failed = $fail1;

                if (   !$self->fail_fast
                    && !length($stop_sig)
                    && $self->retry_passes > 0
                    && @$cur_failed )
                {
                    for my $pass ( 1 .. $self->retry_passes ) {
                        last unless @$cur_failed && !length($stop_sig);
                        if ( $self->retry_wait > 0 ) {
                            my $until = time() + $self->retry_wait;
                            while ( time() < $until && !length($stop_sig) ) {
                                sleep(0.1);
                            }
                        }
                        last if length $stop_sig;

                        my @retry_items = map { $_->{item} } @$cur_failed;
                        my $rw          = $self->parallel > 2 ? 2 : $self->parallel;
                        my ( $ok_r, $fail_r )
                          = $use_async
                          ? $self->_run_batch_async( \@retry_items, $rw,
                            "Retry $pass/" . $self->retry_passes, \$stop_sig )
                          : $self->_run_batch_sync( \@retry_items,
                            "Retry $pass/" . $self->retry_passes, \$stop_sig );

                        push @$all_ok, @$ok_r;
                        $cur_failed = $fail_r;
                    }
                }
            };
            my $err = $@;

            $self->ledger->flush;
            $self->_cleanup_cfg_dir;

            die $err if $err;

            if ( length $stop_sig ) {
                return {
                    ok          => 0,
                    succeeded   => $all_ok,
                    failed      => $cur_failed,
                    interrupted => 1,
                    signal      => $stop_sig,
                    exit_code   => ( $stop_sig eq 'INT' ? 130 : 143 ),
                };
            }

            return {
                ok          => ( @$cur_failed == 0 ) ? 1 : 0,
                succeeded   => $all_ok,
                failed      => $cur_failed,
                interrupted => 0,
                exit_code   => ( @$cur_failed == 0 ) ? 0 : 1,
            };
        }
    );
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Transfer::Pool - Cross-platform Proc::Background parallel download supervisor

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Transfer::Pool>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Transfer::Pool;

    my $pool = AI::SaveTheModels::Transfer::Pool->new(
        models_dir => '/var/lib/models',
        parallel   => 4,
        verify     => 1,
    );

    my $summary = $pool->run(\@queue_items);
    exit $summary->{exit_code} unless $summary->{ok};

=head1 DESCRIPTION

C<AI::SaveTheModels::Transfer::Pool> supervises concurrent resumable file
downloads across POSIX and Windows using L<Proc::Background> (when supported
by the selected downloader) or sequential fallback via
L<AI::SaveTheModels::Downloader::HTTPTiny>.

Key guarantees include:

=over 4

=item *

B<Locking & Ledger Safety> — Acquires a PID-reentrant C<.stm.lock> file in
C<models_dir>, reloads C<.verified_hashes.json> inside the lock, flushes
periodically (every 30 seconds), and flushes on exit or signal cancellation.

=item *

B<Collision Detection> — Normalizes queue entries and rejects exact or
case-folded destination collisions with conflicting URLs or digests (protecting
Windows and macOS filesystems).

=item *

B<Non-Blocking Incremental Verification> — Streams finished C<.part> files
through SHA256 at 8 MiB per event-loop tick using an C<O_NOFOLLOW> descriptor
before atomically promoting the file into place.

=item *

B<Signal-Safe Teardown & Temp Hygiene> — Probes C<curl> before creating a
private temp directory (C<_cfg_dir>), cleans it on early exit and in
C<DESTROY>, and localizes C<$!> and C<$^E> in C<%SIG> handlers.

=back

=head1 ATTRIBUTES

=over 4

=item C<models_dir>

Required read-only root directory storing downloaded weights, C<.stm.lock>,
and C<.verified_hashes.json>.

=item C<parallel>

Maximum concurrent worker slots (default C<1>, minimum C<1>, capped at C<32>
on Win32). Non-finite values are rejected by the type constraint.

=item C<verify>

Boolean enabling SHA256 verification and ledger caching (default C<1>).

=item C<retries>

Per-file retry attempts within a batch (default C<5>, minimum C<1>).

=item C<retry_passes>

End-of-batch cooldown retry passes for failed files (default C<2>, minimum
C<0>). Retry passes cap concurrency at C<min(parallel, 2)>.

=item C<retry_wait>

Cooldown seconds between retry passes (default C<30>, validated via
C<FiniteNonNegNum>).

=item C<backoff_base>

Base seconds for exponential per-file retry backoff (default C<5>, validated
via C<FiniteNonNegNum>).

=item C<timeout>

Network timeout in seconds passed to downloaders (default C<120>, minimum
C<10>).

=item C<fail_fast>

Boolean aborting remaining spawns and skipping retry passes after the first
failure (default C<0>).

=item C<progress_enabled>

Optional boolean overriding automatic TTY detection in
L<AI::SaveTheModels::UI::Progress>. Defaults to C<undef>.

=item C<quiet>

Boolean suppressing progress and event output on stdout/stderr (default C<0>).

=item C<downloader>

Lazy downloader consuming L<AI::SaveTheModels::Role::Downloader>. Probes
L<AI::SaveTheModels::Downloader::Curl> first (allocating C<_cfg_dir> only if
C<curl> is available) and falls back to
L<AI::SaveTheModels::Downloader::HTTPTiny>.

=item C<ledger>

Lazy L<AI::SaveTheModels::Integrity::Ledger> anchored at
C<E<lt>models_dirE<gt>/.verified_hashes.json>.

=item C<worker>

Lazy L<AI::SaveTheModels::Transfer::Worker> configured with C<verify>,
C<retries>, and C<backoff_base>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $pool->run($raw_items) >>

Normalizes C<$raw_items> (arrayref of
L<AI::SaveTheModels::Transfer::QueueItem> objects or hashrefs), acquires
C<.stm.lock>, executes the primary batch (async or sync) and any cooldown
retry passes, flushes the ledger, removes C<_cfg_dir>, and returns a summary
hashref with keys C<ok>, C<succeeded>, C<failed>, C<interrupted>, optional
C<signal>, and C<exit_code> (C<0> success, C<1> failure, C<130> C<INT>, C<143>
C<TERM>/C<HUP>/C<BREAK>).

=item C<< $pool->DESTROY >>

Safely removes any lazily created private C<_cfg_dir> while localizing
C<$!>, C<$?>, C<$@>, and C<$^E>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Conflicting queue destination collision for 'E<lt>destE<gt>' ...>

Thrown during queue normalization when two entries target the same exact or
case-folded destination path with differing URLs or SHA256 digests.

=item C<!!  [FAIL] E<lt>destE<gt>: E<lt>reasonE<gt>>

Logged via L<AI::SaveTheModels::UI::Progress> and recorded in
C<< $summary->{failed} >> when spawning, downloading, size validation, SHA256
verification, or atomic replacement fails.

=item Type coercion failures on numeric attributes

Non-finite values (C<NaN>, C<Inf>, C<-Inf>), negative floats on
C<FiniteNonNegNum> attributes, or references fail C<Types::Standard> /
L<AI::SaveTheModels::Types> validation at construction time.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Proxy, TLS, and
C<HF_TOKEN> handling are delegated to the active downloader instance.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Digest::SHA>, L<File::Basename>, L<File::Path>, L<File::Spec>,
L<POSIX>, L<Scalar::Util>, L<Time::HiRes>.

=item *

CPAN modules: L<Moo>, L<Types::Standard> (plus L<Proc::Background> via
L<AI::SaveTheModels::Downloader::Curl>).

=item *

Distribution modules: L<AI::SaveTheModels::Downloader::Curl>,
L<AI::SaveTheModels::Downloader::HTTPTiny>,
L<AI::SaveTheModels::Integrity::Ledger>, L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Security>, L<AI::SaveTheModels::Transfer::QueueItem>,
L<AI::SaveTheModels::Transfer::Worker>, L<AI::SaveTheModels::Types>,
L<AI::SaveTheModels::UI::Progress>.

=back

=head1 INCOMPATIBILITIES

On Windows (C<is_win()>), C<parallel> is capped at C<32> worker slots to stay
within safe Win32 handle/process polling limits.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

If the selected downloader does not implement C<spawn_download> (such as
L<AI::SaveTheModels::Downloader::HTTPTiny>), C<run> executes sequentially via
C<_run_batch_sync> regardless of C<parallel>.

=item *

When a signal arrives during C<sleep>, cooperative cancellation takes effect
after the short poll interval (50 ms async, 100 ms cooldown wait) or after
an active synchronous download returns.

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

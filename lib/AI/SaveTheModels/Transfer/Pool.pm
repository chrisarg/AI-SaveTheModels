package AI::SaveTheModels::Transfer::Pool;
# ABSTRACT: Cross-platform Proc::Background parallel transfer pool supervisor

use v5.36;

# VERSION

use Moo;
use File::Basename qw(basename);
use File::Path qw(remove_tree);
use File::Spec;
use Time::HiRes qw(sleep time);
use Types::Standard qw(Bool ConsumerOf InstanceOf Int Maybe Num Str);

use AI::SaveTheModels::Downloader::Curl;
use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Platform qw(acquire_lock release_lock);
use AI::SaveTheModels::Security qw(
  assert_not_symlink
  create_private_tempdir
  file_size_nosymlink
  sanitize_print
);
use AI::SaveTheModels::Transfer::QueueItem;
use AI::SaveTheModels::Transfer::Worker;
use AI::SaveTheModels::UI::Progress;

has models_dir => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has parallel => (
    is      => 'ro',
    isa     => Int,
    default => sub { 1 },
    coerce  => sub { my $v = int( $_[0] // 1 ); $v < 1 ? 1 : $v },
);

has verify => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 1 },
);

has retries => (
    is      => 'ro',
    isa     => Int,
    default => sub { 5 },
    coerce  => sub { my $v = int( $_[0] // 5 ); $v < 1 ? 1 : $v },
);

has retry_passes => (
    is      => 'ro',
    isa     => Int,
    default => sub { 2 },
    coerce  => sub { my $v = int( $_[0] // 2 ); $v < 0 ? 0 : $v },
);

has retry_wait => (
    is      => 'ro',
    isa     => Num,
    default => sub { 30 },
    coerce  => sub { my $v = $_[0] // 30; $v < 0 ? 0 : $v },
);

has backoff_base => (
    is      => 'ro',
    isa     => Num,
    default => sub { 5 },
);

has timeout => (
    is      => 'ro',
    isa     => Int,
    default => sub { 120 },
    coerce  => sub { my $v = int( $_[0] // 120 ); $v < 10 ? 10 : $v },
);

has fail_fast => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
);

has progress_enabled => (
    is      => 'ro',
    isa     => Maybe [Bool],
    default => sub { undef },
);

has quiet => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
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
    default => sub { undef },
);

sub _build_ledger ($self) {
    my $path = File::Spec->catfile( $self->models_dir, '.verified_hashes.json' );
    return AI::SaveTheModels::Integrity::Ledger->new( ledger_path => $path );
}

sub _build_worker ($self) {
    return AI::SaveTheModels::Transfer::Worker->new(
        verify       => $self->verify,
        retries      => $self->retries,
        backoff_base => $self->backoff_base,
    );
}

sub _build_downloader ($self) {
    my $cfg_dir = create_private_tempdir('stm-curl-XXXXXXXX');
    $self->_cfg_dir($cfg_dir);
    my $curl = AI::SaveTheModels::Downloader::Curl->new(
        timeout => $self->timeout,
        cfg_dir => $cfg_dir,
    );
    return $curl if $curl->check_available;
    return AI::SaveTheModels::Downloader::HTTPTiny->new;
}

sub _normalize_queue ( $self, $raw_items ) {
    my ( %seen_dest, @queue );
    for my $raw (@$raw_items) {
        my $item =
          ref($raw) eq 'HASH'
          ? AI::SaveTheModels::Transfer::QueueItem->new(%$raw)
          : $raw;
        next if $seen_dest{ $item->dest }++;
        push @queue, $item;
    }
    return \@queue;
}

sub _terminate_active ( $active_ref ) {
    for my $slot ( keys %$active_ref ) {
        my $w = delete $active_ref->{$slot};
        if ( $w->{proc} && $w->{proc}->alive ) {
            eval { $w->{proc}->die };
        }
        $w->{cleanup}->() if $w->{cleanup};
    }
    return;
}

sub _run_batch_async ( $self, $queue, $max_workers, $label, $stop_sig_ref ) {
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

    my @pending;
    my @succeeded;
    my @failed;

    # Pre-check cached/verified files before launching external processes
    for my $item (@$queue) {
        last if length $$stop_sig_ref;
        my $chk = $worker->check_existing( $item, $ledger );
        if ( $chk->{skip} ) {
            $ui->done_files( $ui->done_files + 1 );
            $ui->done_bytes( $ui->done_bytes + ( $chk->{size} // 0 ) );
            $ui->log_event(
                sprintf(
                    '==> [SKIP %s] %s/%s (%s)',
                    $chk->{reason},
                    $item->model_id,
                    basename( $item->dest ),
                    $ui->fmt_size( $chk->{size} // 0 )
                )
            );
            push @succeeded, { item => $item, skipped => $chk->{reason}, size => $chk->{size} };
            next;
        }
        my $had_part = ( ( file_size_nosymlink( $item->part_path ) // 0 ) > 0 ) ? 1 : 0;
        push @pending, {
            item        => $item,
            round       => 1,
            max_rounds  => $had_part ? 2 : 1,
            attempt     => 1,
            next_try_at => 0,
            last_error  => '',
        };
    }

    my @free_slots  = ( 1 .. $max_workers );
    my %active;
    my $last_render = 0;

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
        while ( @pending && @free_slots && !( $self->fail_fast && @failed ) && !length($$stop_sig_ref) ) {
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
                $ui->log_event( "!!  [FAIL] " . $item->dest . ": $err", 1 );
                push @failed, { item => $item, error => $err };
                next;
            }

            $active{$slot} = {
                slot    => $slot,
                job     => $job,
                proc    => $spawned->{proc},
                cleanup => $spawned->{cleanup},
            };
            $ui->set_slot( $slot, $item, 'DL' );
        }
        unshift @pending, @still_waiting if @still_waiting;

        # Poll active Proc::Background workers (~4 Hz) and reap completed processes
        my $reaped = 0;
        for my $slot ( sort { $a <=> $b } keys %active ) {
            my $w    = $active{$slot};
            my $item = $w->{job}{item};
            my $part = $item->part_path;

            if ( $w->{proc}->alive ) {
                my $cur = file_size_nosymlink($part) // 0;
                $ui->update_slot( $slot, $cur, 'DL' );
                next;
            }

            $reaped++;
            delete $active{$slot};
            my $wait_status = $w->{proc}->wait;
            $w->{cleanup}->() if $w->{cleanup};
            $ui->clear_slot($slot);
            @free_slots = sort { $a <=> $b } ( @free_slots, $slot );

            my $cls = $dl->can('classify_exit')
              ? $dl->classify_exit($wait_status)
              : { ok => ( $wait_status == 0 ? 1 : 0 ), exit_code => ( $wait_status >> 8 ), reset_range => 0, error => "exit " . ( $wait_status >> 8 ) };

            my $job = $w->{job};
            if ( $cls->{ok} ) {
                my $vp = $worker->verify_and_promote( $item, $part, $ledger );
                if ( $vp->{ok} ) {
                    $ui->done_files( $ui->done_files + 1 );
                    $ui->done_bytes( $ui->done_bytes + ( $vp->{size} // 0 ) );
                    my $tag = $vp->{verified} ? 'DONE+VERIFIED' : 'DONE';
                    $ui->log_event(
                        sprintf(
                            '==> [%s] %s/%s (%s)',
                            $tag,
                            $item->model_id,
                            basename( $item->dest ),
                            $ui->fmt_size( $vp->{size} // 0 )
                        )
                    );
                    push @succeeded, { item => $item, verified => $vp->{verified}, size => $vp->{size} };
                    next;
                }

                # Verification failed -> unlink corrupted .part and retry Round 2 if eligible
                $job->{last_error} = $vp->{error};
                unlink $part if $vp->{corrupt} && -f $part;
                if ( $vp->{corrupt} && $job->{round} < $job->{max_rounds} ) {
                    $job->{round}++;
                    $job->{attempt}     = 1;
                    $job->{next_try_at} = 0;
                    push @pending, $job;
                    next;
                }
            }
            else {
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
            }

            $ui->done_files( $ui->done_files + 1 );
            $ui->fail_count( $ui->fail_count + 1 );
            $ui->log_event(
                sprintf( '!!  [FAIL] %s: %s', $item->dest, sanitize_print( $job->{last_error} ) ),
                1
            );
            push @failed, { item => $item, error => $job->{last_error} };
        }

        $ledger->flush_if_due(30);

        $now = time();
        if ( $ui->enabled && ( $reaped || ( $now - $last_render ) >= 0.25 ) ) {
            $ui->render;
            $last_render = $now;
        }

        last if $self->fail_fast && @failed && !%active;
        sleep(0.05) if ( %active || @pending ) && !$reaped && !length($$stop_sig_ref);
    }

    $ui->clear_dashboard;
    $ledger->flush;

    return ( \@succeeded, \@failed );
}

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
            $item,
            $dl,
            $ledger,
            on_chunk => sub ($bytes) {
                $ui->update_slot( 1, $bytes, 'DL' );
            },
        );
        $ui->clear_slot(1);
        $ui->done_files( $ui->done_files + 1 );

        if ( $res->{ok} ) {
            $ui->done_bytes( $ui->done_bytes + ( $res->{size} // 0 ) );
            my $tag = $res->{skipped} ? "SKIP $res->{skipped}" : ( $res->{verified} ? 'DONE+VERIFIED' : 'DONE' );
            $ui->log_event(
                sprintf(
                    '==> [%s] %s/%s (%s)',
                    $tag,
                    $item->model_id,
                    basename( $item->dest ),
                    $ui->fmt_size( $res->{size} // 0 )
                )
            );
            push @succeeded, $res;
        }
        else {
            $ui->fail_count( $ui->fail_count + 1 );
            $ui->log_event(
                sprintf( '!!  [FAIL] %s: %s', $item->dest, sanitize_print( $res->{error} ) ),
                1
            );
            push @failed, { item => $item, error => $res->{error} };
            last if $self->fail_fast;
        }
        $ledger->flush_if_due(30);
    }

    $ui->clear_dashboard;
    $ledger->flush;
    return ( \@succeeded, \@failed );
}

sub run ( $self, $raw_items ) {
    my $queue = $self->_normalize_queue($raw_items);
    return {
        ok          => 1,
        succeeded   => [],
        failed      => [],
        interrupted => 0,
        exit_code   => 0,
    } unless @$queue;

    my $lock_path = File::Spec->catfile( $self->models_dir, '.stm.lock' );
    my $lock      = acquire_lock($lock_path);

    my $stop_sig = '';
    local $SIG{INT}   = sub { $stop_sig ||= 'INT'; };
    local $SIG{TERM}  = sub { $stop_sig ||= 'TERM'; };
    local $SIG{HUP}   = sub { $stop_sig ||= 'HUP'; };
    local $SIG{BREAK} = sub { $stop_sig ||= 'BREAK'; } if exists $SIG{BREAK};

    my ( $all_ok, $cur_failed ) = ( [], [] );
    my $use_async = $self->downloader->can('spawn_download') ? 1 : 0;

    eval {
        my ( $ok1, $fail1 ) =
          $use_async
          ? $self->_run_batch_async( $queue, $self->parallel, 'Overall', \$stop_sig )
          : $self->_run_batch_sync( $queue, 'Overall', \$stop_sig );

        push @$all_ok, @$ok1;
        $cur_failed = $fail1;

        if (  !$self->fail_fast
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
                my $rw = $self->parallel > 2 ? 2 : $self->parallel;
                my ( $ok_r, $fail_r ) =
                  $use_async
                  ? $self->_run_batch_async( \@retry_items, $rw, "Retry $pass/" . $self->retry_passes, \$stop_sig )
                  : $self->_run_batch_sync( \@retry_items, "Retry $pass/" . $self->retry_passes, \$stop_sig );

                push @$all_ok, @$ok_r;
                $cur_failed = $fail_r;
            }
        }
    };
    my $err = $@;

    $self->ledger->flush;
    release_lock($lock);
    if ( defined $self->_cfg_dir && -d $self->_cfg_dir ) {
        remove_tree( $self->_cfg_dir, { safe => 1 } );
        $self->_cfg_dir(undef);
    }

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

=head1 NAME

AI::SaveTheModels::Transfer::Pool - Cross-platform Proc::Background parallel download supervisor

=head1 DESCRIPTION

Supervises concurrent resumable file downloads across POSIX and Windows using
L<Proc::Background>, enforcing exclusive C<.stm.lock> locking, queue
deduplication, periodic C<.verified_hashes.json> flushing, signal-safe teardown,
and automatic end-of-batch cooldown retry passes.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

package AI::SaveTheModels::UI::Progress;
# ABSTRACT: Multi-worker ANSI TTY progress dashboard with Term::ProgressBar and Log::Any fallback

use v5.36;

# VERSION

use Moo;
use File::Basename qw(basename);
use Log::Any qw($log);
use Term::ANSIColor qw(colored);
use Term::ProgressBar ();
use Time::HiRes qw(time);
use Types::Standard qw(Bool HashRef Int Str);

use AI::SaveTheModels::Platform qw(ansi_ok term_cols);
use AI::SaveTheModels::Security qw(sanitize_print);
use AI::SaveTheModels::Types qw(FiniteNonNegNum);

has label => (
    is      => 'ro',
    isa     => Str,
    default => sub { 'Overall' },
);

has enabled => (
    is      => 'ro',
    isa     => Bool,
    default => sub { ansi_ok() },
);

has quiet => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
);

has total_files => (
    is      => 'rw',
    isa     => Int,
    default => sub { 0 },
);

has done_files => (
    is      => 'rw',
    isa     => Int,
    default => sub { 0 },
);

has fail_count => (
    is      => 'rw',
    isa     => Int,
    default => sub { 0 },
);

# Security invariant (SEC-16): Reject NaN/Inf/negative values in byte counters.
has total_bytes => (
    is      => 'rw',
    isa     => FiniteNonNegNum,
    default => sub { 0 },
);

has done_bytes => (
    is      => 'rw',
    isa     => FiniteNonNegNum,
    default => sub { 0 },
);

has _slots => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

has _drawn_lines => (
    is      => 'rw',
    isa     => Int,
    default => sub { 0 },
);

sub fmt_size ( $self_or_class, $bytes ) {
    $bytes //= 0;
    return sprintf( '%.2f TB', $bytes / ( 1024**4 ) ) if $bytes >= 1024**4;
    return sprintf( '%.2f GB', $bytes / ( 1024**3 ) ) if $bytes >= 1024**3;
    return sprintf( '%.1f MB', $bytes / ( 1024**2 ) ) if $bytes >= 1024**2;
    return sprintf( '%.1f KB', $bytes / 1024 )        if $bytes >= 1024;
    return sprintf( '%d B',    $bytes );
}

sub fmt_rate ( $self_or_class, $bps ) {
    $bps //= 0;
    return sprintf( '%6.1f MB/s', $bps / ( 1024**2 ) ) if $bps >= 1024**2;
    return sprintf( '%6.1f KB/s', $bps / 1024 )        if $bps >= 1024;
    return sprintf( '%6.0f B/s ', $bps );
}

sub fmt_eta ( $self_or_class, $secs ) {
    return '--:--' unless defined $secs && $secs >= 0 && $secs < 86400 * 7;
    my $s = int($secs);
    my $h = int( $s / 3600 );
    my $m = int( ( $s % 3600 ) / 60 );
    $s = $s % 60;
    return $h > 0 ? sprintf( '%dh%02dm', $h, $m ) : sprintf( '%02d:%02d', $m, $s );
}

sub _fmt_bar ( $pct, $width ) {
    $width = 10 if $width < 10;
    $pct   = 0  if $pct < 0;
    $pct   = 100 if $pct > 100;
    my $filled = int( ( $pct / 100 ) * $width + 0.5 );
    $filled = $width if $filled > $width;
    return '[' . ( '#' x $filled ) . ( '-' x ( $width - $filled ) ) . ']';
}

sub set_slot ( $self, $slot, $item, $phase = 'DL' ) {
    $self->_slots->{$slot} = {
        name    => sanitize_print( basename( $item->dest ) ),
        size    => $item->size // 0,
        cur     => 0,
        phase   => $phase,
        samples => [ [ time(), 0 ] ],
    };
    return;
}

sub update_slot ( $self, $slot, $cur_bytes, $phase = undef ) {
    my $s = $self->_slots->{$slot} or return;
    $s->{cur}   = $cur_bytes // 0;
    $s->{phase} = $phase if defined $phase;

    my $now = time();
    push @{ $s->{samples} }, [ $now, $s->{cur} ];
    while ( @{ $s->{samples} } > 2 && ( $now - $s->{samples}[0][0] ) > 5.0 ) {
        shift @{ $s->{samples} };
    }
    return;
}

sub clear_slot ( $self, $slot ) {
    delete $self->_slots->{$slot};
    return;
}

sub _slot_rate ($s) {
    my $samples = $s->{samples} // [];
    return 0 if @$samples < 2;
    my $dt = $samples->[-1][0] - $samples->[0][0];
    return 0 if $dt <= 0.05;
    my $db = $samples->[-1][1] - $samples->[0][1];
    return $db > 0 ? ( $db / $dt ) : 0;
}

sub clear_dashboard ($self) {
    return unless $self->enabled && $self->_drawn_lines > 0;
    my $n = $self->_drawn_lines;
    print "\r\e[${n}A\e[J";
    $self->_drawn_lines(0);
    return;
}

sub log_event ( $self, $msg, $is_err = 0 ) {
    $log->infof( '%s', $msg )  if !$is_err;
    $log->warnf( '%s', $msg )  if $is_err;
    return if $self->quiet;

    $self->clear_dashboard;
    my $safe = sanitize_print($msg);
    if ($is_err) {
        warn( $self->enabled ? colored( "$safe\n", 'red' ) : "$safe\n" );
    }
    else {
        print "$safe\n";
    }
    return;
}

sub render ($self) {
    return if $self->quiet || !$self->enabled;

    my $cols  = term_cols();
    my $bar_w = $cols >= 100 ? 22 : 14;
    my ( $active_bytes, $total_rate ) = ( 0, 0 );
    my @rows;

    for my $slot ( sort { $a <=> $b } keys %{ $self->_slots } ) {
        my $s    = $self->_slots->{$slot};
        my $sz   = $s->{size} // 0;
        my $cur  = $s->{cur}  // 0;
        my $rate = _slot_rate($s);
        $active_bytes += $cur;
        $total_rate   += $rate;

        my $nm = substr( $s->{name}, 0, 24 );
        my $line;
        if ( $s->{phase} eq 'VERIFY' ) {
            $line = sprintf( '  [W%d] %-24s [VERIFYING SHA256] %8s', $slot, $nm, $self->fmt_size($cur) );
        }
        elsif ( $sz > 0 ) {
            my $pct = ( $cur / $sz ) * 100;
            $pct = 99.9 if $pct >= 99.95 && $cur < $sz;
            my $eta = $rate > 0 ? $self->fmt_eta( ( $sz - $cur ) / $rate ) : '--:--';
            $line = sprintf(
                '  [W%d] %-24s %s %5.1f%% %8s/%-8s %s %6s',
                $slot, $nm, _fmt_bar( $pct, $bar_w ), $pct,
                $self->fmt_size($cur), $self->fmt_size($sz),
                $self->fmt_rate($rate), $eta
            );
        }
        else {
            $line = sprintf(
                '  [W%d] %-24s [downloading] %9s %s',
                $slot, $nm, $self->fmt_size($cur), $self->fmt_rate($rate)
            );
        }
        push @rows, substr( $line, 0, $cols - 1 );
    }

    my $overall_done = $self->done_bytes + $active_bytes;
    my $total_b      = $self->total_bytes;
    my $total_f      = $self->total_files || 1;
    my $pct          = $total_b > 0 ? ( ( $overall_done / $total_b ) * 100 ) : ( ( $self->done_files / $total_f ) * 100 );
    $pct = 100 if $pct > 100;
    my $eta =
      ( $total_b > 0 && $total_rate > 0 && $total_b > $overall_done )
      ? $self->fmt_eta( ( $total_b - $overall_done ) / $total_rate )
      : '--:--';
    my $fail_s = $self->fail_count ? ' (' . $self->fail_count . ' fail)' : '';

    my $header = sprintf(
        '%s %s %5.1f%% | %d/%d files%s | %s / %s | %s | ETA %s',
        $self->label, _fmt_bar( $pct, $bar_w + 2 ), $pct,
        $self->done_files, $self->total_files, $fail_s,
        $self->fmt_size($overall_done), $self->fmt_size($total_b),
        $self->fmt_rate($total_rate), $eta
    );

    $self->clear_dashboard;
    my @lines = ( substr( $header, 0, $cols - 1 ), @rows );
    print join( "\n", @lines ) . "\n";
    $self->_drawn_lines( scalar(@lines) );
    return;
}

sub make_single_bar ( $self, $name, $count ) {
    return Term::ProgressBar->new(
        {
            name  => $name,
            count => $count || 1,
            ETA   => 'linear',
        }
    );
}

=head1 NAME

AI::SaveTheModels::UI::Progress - Progress bars, throughput/ETA tracking, and Log::Any output

=head1 DESCRIPTION

Renders a live multi-worker ANSI progress dashboard on interactive TTYs (with
5-second sliding-window throughput and ETA calculations, L<Term::ProgressBar>
helpers, and L<Term::ANSIColor> highlighting) while cleanly falling back to
plain L<Log::Any> output on non-TTY streams.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

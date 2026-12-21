package AI::SaveTheModels::UI::Progress;
# ABSTRACT: Multi-worker ANSI TTY progress dashboard with Term::ProgressBar and Log::Any fallback

use v5.36;

# VERSION

use Moo;
use File::Basename    qw(basename);
use Log::Any          qw($log);
use Term::ANSIColor   qw(colored);
use Term::ProgressBar ();
use Time::HiRes       qw(time);
use Types::Standard   qw(Bool HashRef Int Str);

use AI::SaveTheModels::Platform qw(ansi_ok term_cols);
use AI::SaveTheModels::Security qw(sanitize_print);
use AI::SaveTheModels::Types    qw(FiniteNonNegNum);

has label => (
    is      => 'ro',
    isa     => Str,
    default => sub {'Overall'},
);

has enabled => (
    is      => 'ro',
    isa     => Bool,
    default => sub { ansi_ok() },
);

has quiet => (
    is      => 'ro',
    isa     => Bool,
    default => sub {0},
);

has total_files => (
    is      => 'rw',
    isa     => Int,
    default => sub {0},
);

has done_files => (
    is      => 'rw',
    isa     => Int,
    default => sub {0},
);

has fail_count => (
    is      => 'rw',
    isa     => Int,
    default => sub {0},
);

# Security invariant (SEC-16): Reject NaN/Inf/negative values in byte counters.
has total_bytes => (
    is      => 'rw',
    isa     => FiniteNonNegNum,
    default => sub {0},
);

has done_bytes => (
    is      => 'rw',
    isa     => FiniteNonNegNum,
    default => sub {0},
);

has _slots => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

has _drawn_lines => (
    is      => 'rw',
    isa     => Int,
    default => sub {0},
);

=for ui
Interactive TTY rendering tracks `_drawn_lines` so each `render` call moves
the cursor up (`\e[<N>A`) and clears to end-of-screen (`\e[J`) before drawing
the updated header and per-worker rows. Throughput and ETA are computed over a
5-second sliding window of `[timestamp, byte_count]` samples per slot (keeping
at least two samples when active). Every displayed filename and event message
passes through `sanitize_print` to block ANSI/control/bidi injection from
untrusted remote paths or diagnostics. When `enabled` is false (non-TTY), the
dashboard stays silent and events route through `Log::Any` and plain output.

=cut

#-----------------------------------------------------------------------------
# Purpose : Format a byte count into a human-readable binary unit string.
# Args    : $self_or_class - Object instance or class name.
#           $bytes         - Byte count (undef treated as 0).
# Returns : Formatted string using B, KB, MB, GB, or TB.
# Throws  : None.
#-----------------------------------------------------------------------------
sub fmt_size ( $self_or_class, $bytes ) {
    $bytes //= 0;
    return sprintf( '%.2f TB', $bytes / ( 1024**4 ) ) if $bytes >= 1024**4;
    return sprintf( '%.2f GB', $bytes / ( 1024**3 ) ) if $bytes >= 1024**3;
    return sprintf( '%.1f MB', $bytes / ( 1024**2 ) ) if $bytes >= 1024**2;
    return sprintf( '%.1f KB', $bytes / 1024 )        if $bytes >= 1024;
    return sprintf( '%d B',    $bytes );
}

#-----------------------------------------------------------------------------
# Purpose : Format a throughput rate in bytes/sec with fixed-width alignment.
# Args    : $self_or_class - Object instance or class name.
#           $bps           - Transfer rate in bytes per second (undef -> 0).
# Returns : Fixed-width string in B/s, KB/s, or MB/s.
# Throws  : None.
#-----------------------------------------------------------------------------
sub fmt_rate ( $self_or_class, $bps ) {
    $bps //= 0;
    return sprintf( '%6.1f MB/s', $bps / ( 1024**2 ) ) if $bps >= 1024**2;
    return sprintf( '%6.1f KB/s', $bps / 1024 )        if $bps >= 1024;
    return sprintf( '%6.0f B/s ', $bps );
}

#-----------------------------------------------------------------------------
# Purpose : Format an estimated remaining duration in MM:SS or XhYYm form.
# Args    : $self_or_class - Object instance or class name.
#           $secs          - Seconds remaining.
# Returns : Formatted ETA string, or '--:--' if undefined, negative, or >= 7d.
# Throws  : None.
#-----------------------------------------------------------------------------
sub fmt_eta ( $self_or_class, $secs ) {
    return '--:--' unless defined $secs && $secs >= 0 && $secs < 86400 * 7;
    my $s = int($secs);
    my $h = int( $s / 3600 );
    my $m = int( ( $s % 3600 ) / 60 );
    $s = $s % 60;
    return $h > 0 ? sprintf( '%dh%02dm', $h, $m ) : sprintf( '%02d:%02d', $m, $s );
}

#-----------------------------------------------------------------------------
# Purpose : Render an ASCII progress bar bounded to [0, 100] percent.
# Args    : $pct   - Completion percentage.
#           $width - Bar inner width in characters (minimum 10).
# Returns : Bracketed bar string such as '[#####-----]'.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _fmt_bar ( $pct, $width ) {
    $width = 10  if $width < 10;
    $pct   = 0   if $pct < 0;
    $pct   = 100 if $pct > 100;
    my $filled = int( ( $pct / 100 ) * $width + 0.5 );
    $filled = $width if $filled > $width;
    return '[' . ( '#' x $filled ) . ( '-' x ( $width - $filled ) ) . ']';
}

#-----------------------------------------------------------------------------
# Purpose : Initialize or replace tracking state for a worker slot.
# Args    : $self  - AI::SaveTheModels::UI::Progress instance.
#           $slot  - Worker slot identifier.
#           $item  - QueueItem object supplying dest basename and size.
#           $phase - Phase label (default 'DL').
# Returns : Undef.
# Throws  : None.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Record current progress bytes/phase and trim the 5s rate window.
# Args    : $self      - AI::SaveTheModels::UI::Progress instance.
#           $slot      - Worker slot identifier.
#           $cur_bytes - Cumulative bytes transferred or hashed.
#           $phase     - Optional phase update (e.g. 'VERIFY').
# Returns : Undef.
# Throws  : None.
#-----------------------------------------------------------------------------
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

# Remove tracking state for a finished worker slot.
sub clear_slot ( $self, $slot ) {
    delete $self->_slots->{$slot};
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Compute instantaneous bytes/sec over a slot's sliding sample queue.
# Args    : $s - Slot state HashRef containing samples ArrayRef.
# Returns : Non-negative rate in bytes/sec (0 if fewer than 2 samples or dt<=0.05).
# Throws  : None.
#-----------------------------------------------------------------------------
sub _slot_rate ($s) {
    my $samples = $s->{samples} // [];
    return 0 if @$samples < 2;
    my $dt = $samples->[-1][0] - $samples->[0][0];
    return 0 if $dt <= 0.05;
    my $db = $samples->[-1][1] - $samples->[0][1];
    return $db > 0 ? ( $db / $dt ) : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Erase previously rendered ANSI dashboard lines from the terminal.
# Args    : $self - AI::SaveTheModels::UI::Progress instance.
# Returns : Undef (resets _drawn_lines to 0).
# Throws  : None.
#-----------------------------------------------------------------------------
sub clear_dashboard ($self) {
    return unless $self->enabled && $self->_drawn_lines > 0;
    my $n = $self->_drawn_lines;
    print "\r\e[${n}A\e[J";    # Move cursor up N lines and erase to screen end
    $self->_drawn_lines(0);
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Log a sanitized progress or error event via Log::Any and terminal.
# Args    : $self   - AI::SaveTheModels::UI::Progress instance.
#           $msg    - Message text to log and print.
#           $is_err - Bool (default 0); emit via warn/red when true.
# Returns : Undef.
# Throws  : None.
#-----------------------------------------------------------------------------
sub log_event ( $self, $msg, $is_err = 0 ) {
    $log->infof( '%s', $msg ) if !$is_err;
    $log->warnf( '%s', $msg ) if $is_err;
    return                    if $self->quiet;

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

#-----------------------------------------------------------------------------
# Purpose : Redraw the overall summary header and all active worker rows.
# Args    : $self - AI::SaveTheModels::UI::Progress instance.
# Returns : Undef.
# Throws  : None.
#-----------------------------------------------------------------------------
sub render ($self) {
    return if $self->quiet || !$self->enabled;

    # Phase 1: Format active worker rows and aggregate live bytes/rate.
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
            $line = sprintf( '  [W%d] %-24s [VERIFYING SHA256] %8s', $slot, $nm,
                $self->fmt_size($cur) );
        }
        elsif ( $sz > 0 ) {
            my $pct = ( $cur / $sz ) * 100;
            $pct = 99.9 if $pct >= 99.95 && $cur < $sz;
            my $eta = $rate > 0 ? $self->fmt_eta( ( $sz - $cur ) / $rate ) : '--:--';
            $line = sprintf(
                '  [W%d] %-24s %s %5.1f%% %8s/%-8s %s %6s',
                $slot, $nm, _fmt_bar( $pct, $bar_w ),
                $pct,
                $self->fmt_size($cur),
                $self->fmt_size($sz),
                $self->fmt_rate($rate), $eta
            );
        }
        else {
            $line = sprintf(
                '  [W%d] %-24s [downloading] %9s %s',
                $slot, $nm,
                $self->fmt_size($cur),
                $self->fmt_rate($rate)
            );
        }
        push @rows, substr( $line, 0, $cols - 1 );
    }

    # Phase 2: Format aggregate header line and replace previous frame.
    my $overall_done = $self->done_bytes + $active_bytes;
    my $total_b      = $self->total_bytes;
    my $total_f      = $self->total_files || 1;
    my $pct
      = $total_b > 0
      ? ( ( $overall_done / $total_b ) * 100 )
      : ( ( $self->done_files / $total_f ) * 100 );
    $pct = 100 if $pct > 100;
    my $eta
      = ( $total_b > 0 && $total_rate > 0 && $total_b > $overall_done )
      ? $self->fmt_eta( ( $total_b - $overall_done ) / $total_rate )
      : '--:--';
    my $fail_s = $self->fail_count ? ' (' . $self->fail_count . ' fail)' : '';

    my $header = sprintf(
        '%s %s %5.1f%% | %d/%d files%s | %s / %s | %s | ETA %s',
        $self->label,                   _fmt_bar( $pct, $bar_w + 2 ),
        $pct,                           $self->done_files,
        $self->total_files,             $fail_s,
        $self->fmt_size($overall_done), $self->fmt_size($total_b),
        $self->fmt_rate($total_rate),   $eta
    );

    $self->clear_dashboard;
    my @lines = ( substr( $header, 0, $cols - 1 ), @rows );
    print join( "\n", @lines ) . "\n";
    $self->_drawn_lines( scalar(@lines) );
    return;
}

# Create a linear Term::ProgressBar helper for single-stream CLI operations.
sub make_single_bar ( $self, $name, $count ) {
    return Term::ProgressBar->new(
        {   name  => $name,
            count => $count || 1,
            ETA   => 'linear',
        }
    );
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::UI::Progress - Progress bars, throughput/ETA tracking, and Log::Any output

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::UI::Progress>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::UI::Progress;

    my $ui = AI::SaveTheModels::UI::Progress->new(
        label       => 'Overall',
        total_files => 4,
        total_bytes => 10_000_000,
    );

    $ui->set_slot( 1, $item, 'DL' );
    $ui->update_slot( 1, 512_000, 'DL' );
    $ui->render;
    $ui->clear_dashboard;
    $ui->log_event('==> [DONE] model/file.gguf (10.0 MB)');

=head1 DESCRIPTION

C<AI::SaveTheModels::UI::Progress> renders a live multi-worker ANSI progress
dashboard on interactive TTYs (with 5-second sliding-window throughput and ETA
calculations, L<Term::ProgressBar> helpers, and L<Term::ANSIColor>
highlighting) while cleanly falling back to L<Log::Any> logging on non-TTY
streams.

Byte counters (C<total_bytes> and C<done_bytes>) are constrained via
C<FiniteNonNegNum> to reject C<NaN>, C<Inf>, C<-Inf>, and negative values.
Displayed filenames and event messages are sanitized through
L<AI::SaveTheModels::Security/sanitize_print>.

=head1 ATTRIBUTES

=over 4

=item C<label>

Dashboard header label string. Defaults to C<'Overall'>.

=item C<enabled>

Boolean enabling ANSI terminal redraws. Defaults to
L<AI::SaveTheModels::Platform/ansi_ok>.

=item C<quiet>

Boolean suppressing terminal stdout/stderr output (still logs via L<Log::Any>).
Defaults to C<0>.

=item C<total_files>

Read-write integer total file count. Defaults to C<0>.

=item C<done_files>

Read-write integer completed file count. Defaults to C<0>.

=item C<fail_count>

Read-write integer failed file count. Defaults to C<0>.

=item C<total_bytes>

Read-write byte total validated by C<FiniteNonNegNum>. Defaults to C<0>.

=item C<done_bytes>

Read-write completed byte total validated by C<FiniteNonNegNum>. Defaults to
C<0>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< fmt_size($bytes) >>

Class or instance method formatting a byte count into C<B>, C<KB>, C<MB>,
C<GB>, or C<TB>.

=item C<< fmt_rate($bps) >>

Class or instance method formatting bytes/sec as fixed-width C<B/s>, C<KB/s>,
or C<MB/s>.

=item C<< fmt_eta($secs) >>

Class or instance method formatting remaining seconds as C<MM:SS>, C<XhYYm>,
or C<'--:--'> when invalid or at least 7 days.

=item C<< $ui->set_slot( $slot, $item, $phase = 'DL' ) >>

Registers a worker slot with sanitized basename, expected size, phase, and an
initial sliding-window sample.

=item C<< $ui->update_slot( $slot, $cur_bytes, $phase = undef ) >>

Updates byte count (and optional phase) for C<$slot> and prunes rate samples
older than 5 seconds while keeping at least two samples.

=item C<< $ui->clear_slot($slot) >>

Removes C<$slot> from the active worker map.

=item C<< $ui->clear_dashboard >>

Erases previously drawn dashboard lines using ANSI cursor-up/erase sequences
when C<enabled> is true.

=item C<< $ui->log_event( $msg, $is_err = 0 ) >>

Logs C<$msg> to L<Log::Any> (C<infof> or C<warnf>), clears any active
dashboard frame, sanitizes C<$msg>, and prints to stdout or warns to stderr
(red when C<enabled> is true).

=item C<< $ui->render >>

Formats and redraws the summary header and all active worker rows truncated to
C<term_cols() - 1>.

=item C<< $ui->make_single_bar( $name, $count ) >>

Returns a L<Term::ProgressBar> instance configured with linear ETA estimation.

=back

=head1 DIAGNOSTICS

This module does not normally die during rendering. Construction or mutation
with non-finite or negative byte totals throws a L<Type::Tiny> validation
error from C<FiniteNonNegNum>.

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly; ANSI capability and
terminal width detection are delegated to L<AI::SaveTheModels::Platform>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Basename>, L<Term::ANSIColor>, L<Time::HiRes>.

=item *

CPAN modules: L<Log::Any>, L<Moo>, L<Term::ProgressBar>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Security>, L<AI::SaveTheModels::Types>.

=back

=head1 INCOMPATIBILITIES

None reported. On terminals lacking ANSI escape support (or non-TTY streams),
C<ansi_ok()> disables cursor redraws automatically.

=head1 BUGS AND LIMITATIONS

Worker filenames longer than 24 characters are truncated in dashboard rows,
and rendered lines are truncated to C<term_cols() - 1> characters.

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

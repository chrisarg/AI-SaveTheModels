package AI::SaveTheModels::CLI::Cmd::Size;
# ABSTRACT: Dry-run exact file count and byte accounting for selected models

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Query exact file counts and byte totals for selected models without downloading';

use AI::SaveTheModels::UI::Progress;

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub { 'all' },
    doc     => 'Comma-separated model tiers to measure (default: all)',
);

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated specific model IDs to measure',
);

sub run ($self) {
    my $app = $self->build_app;
    my $res = $app->measure_size(
        tiers  => $self->split_csv( $self->tiers ),
        models => $self->split_csv( $self->models ),
    );

    printf "%-26s %-11s %7s %12s\n", 'ID', 'TIER', 'FILES', 'SIZE';
    printf "%-26s %-11s %7s %12s\n", '-' x 26, '-' x 11, '-' x 7, '-' x 12;
    for my $r ( @{ $res->{models} } ) {
        printf "%-26s %-11s %7d %12s\n",
          $r->{id}, $r->{tier}, $r->{files},
          AI::SaveTheModels::UI::Progress->fmt_size( $r->{bytes} );
    }
    printf "\n==> Total: %d file(s), %s\n",
      $res->{total_files},
      AI::SaveTheModels::UI::Progress->fmt_size( $res->{total_bytes} );

    for my $e ( @{ $res->{errors} } ) {
        warn "WARN: Failed to measure '$e->{id}': $e->{error}\n";
    }
    return @{ $res->{errors} } ? 1 : 0;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Size - stm size subcommand

=head1 DESCRIPTION

Implements C<stm size> for dry-run byte and file-count accounting across
configured models.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

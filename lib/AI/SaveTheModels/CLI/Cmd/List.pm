package AI::SaveTheModels::CLI::Cmd::List;
# ABSTRACT: List configured or locally installed models

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'List configured models from ai_config.yaml or locally installed models';

use AI::SaveTheModels::Security qw(sanitize_print);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub { 'all' },
    doc     => 'Comma-separated model tiers to list (default: all)',
);

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated model IDs to list',
);

option installed => (
    is  => 'ro',
    doc => 'List locally installed models from .installed_catalog.json',
);

sub run ($self) {
    my $app  = $self->build_app;
    my $rows = $app->list_models(
        installed => $self->installed ? 1 : 0,
        tiers     => $self->split_csv( $self->tiers ),
        models    => $self->split_csv( $self->models ),
    );

    if ( $self->installed ) {
        printf "%-24s %-12s %-18s %s\n", 'ID', 'TYPE', 'ENGINE', 'PATH';
        printf "%-24s %-12s %-18s %s\n", '-' x 24, '-' x 12, '-' x 18, '-' x 40;
        # Security invariant (SEC-15): Sanitize catalog/config fields before terminal output.
        for my $r (@$rows) {
            printf "%-24s %-12s %-18s %s\n",
              sanitize_print( $r->{id} ),
              sanitize_print( $r->{type} ),
              sanitize_print( $r->{engine} ),
              sanitize_print( $r->{path} );
        }
        return 0;
    }

    printf "%-24s %-11s %-12s %-18s %s\n", 'ID', 'TIER', 'KIND', 'ENGINE', 'SOURCE';
    printf "%-24s %-11s %-12s %-18s %s\n", '-' x 24, '-' x 11, '-' x 12, '-' x 18, '-' x 38;
    for my $r (@$rows) {
        printf "%-24s %-11s %-12s %-18s %s\n",
          sanitize_print( $r->{id} ),
          sanitize_print( $r->{tier} ),
          sanitize_print( $r->{kind} ),
          sanitize_print( $r->{engine} ),
          sanitize_print( $r->{source} );
    }
    return 0;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::List - stm list subcommand

=head1 DESCRIPTION

Implements C<stm list> to tabulate configured catalog entries or locally
installed models.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

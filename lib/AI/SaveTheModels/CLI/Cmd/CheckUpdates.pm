package AI::SaveTheModels::CLI::Cmd::CheckUpdates;
# ABSTRACT: Compare cataloged remote repositories against local downloaded model weights

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Check cataloged repositories for missing, truncated, or changed remote files';

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub { 'all' },
    doc     => 'Comma-separated tiers to check (default: all)',
);

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated model IDs to check',
);

sub run ($self) {
    my $app = $self->build_app;
    my $res = $app->check_updates(
        tiers  => $self->split_csv( $self->tiers ),
        models => $self->split_csv( $self->models ),
    );

    for my $w ( @{ $res->{warnings} } ) {
        warn "WARN: $w\n";
    }

    if ( !@{ $res->{updates} } ) {
        print "==> All checked local models match remote file trees.\n";
        return 0;
    }

    for my $u ( @{ $res->{updates} } ) {
        print "  [UPDATE] $u->{id} ($u->{repo}):\n";
        for my $ch ( @{ $u->{changes} } ) {
            print "    - $ch->{rel_path} ($ch->{reason})\n";
        }
    }
    return 0;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::CheckUpdates - stm check-updates subcommand

=head1 DESCRIPTION

Implements C<stm check-updates> to compare remote repository file lists against
local weight files under C<--models-dir>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

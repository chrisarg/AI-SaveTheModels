package AI::SaveTheModels::CLI::Cmd::Init;
# ABSTRACT: Initialize ai_config.yaml from a bundled hardware profile

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Generate a v2 ai_config.yaml from a bundled hardware profile';

use AI::SaveTheModels::Config::Profiles;

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option profile => (
    is      => 'ro',
    format  => 's',
    default => sub { 'cpu-only' },
    doc     => 'Hardware profile name (run --list-profiles to view all)',
);

option catalog => (
    is      => 'ro',
    format  => 's',
    default => sub { 'default' },
    doc     => 'Bundled starter catalog name (default: default)',
);

option out => (
    is     => 'ro',
    format => 's',
    short  => 'o',
    doc    => 'Output YAML path (default: --config path)',
);

option list_profiles => (
    is  => 'ro',
    doc => 'List available bundled hardware profiles and exit',
);

option dry_run => (
    is  => 'ro',
    doc => 'Print generated YAML to STDOUT instead of writing to disk',
);

sub run ($self) {
    if ( $self->list_profiles ) {
        my $list = AI::SaveTheModels::Config::Profiles->list_profiles;
        print "Available hardware profiles:\n";
        print "  - $_\n" for @$list;
        return 0;
    }

    my $app = $self->build_app;
    my $out = $self->out // $self->effective_config;
    my $res = $app->init_config(
        profile => $self->profile,
        catalog => $self->catalog,
        out     => $out,
        dry_run => $self->dry_run ? 1 : 0,
    );

    if ( $self->dry_run ) {
        print $res->{yaml};
    }
    else {
        print "==> Initialized '$res->{out}' from hardware profile '$res->{profile}'.\n";
    }
    return 0;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Init - stm init subcommand

=head1 DESCRIPTION

Implements C<stm init> to list bundled hardware profiles and generate a
ready-to-use v2 C<ai_config.yaml>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

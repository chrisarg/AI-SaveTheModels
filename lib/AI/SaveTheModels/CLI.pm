package AI::SaveTheModels::CLI;
# ABSTRACT: Root CLI::Osprey application for the stm command

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'SaveTheModels (stm) — Discover, archive, verify, and run open-weight AI models';

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

subcommand init              => 'AI::SaveTheModels::CLI::Cmd::Init';
subcommand doctor            => 'AI::SaveTheModels::CLI::Cmd::Doctor';
subcommand build             => 'AI::SaveTheModels::CLI::Cmd::Build';
subcommand pull              => 'AI::SaveTheModels::CLI::Cmd::Pull';
subcommand verify            => 'AI::SaveTheModels::CLI::Cmd::Verify';
subcommand scan              => 'AI::SaveTheModels::CLI::Cmd::Scan';
subcommand 'check-updates'   => 'AI::SaveTheModels::CLI::Cmd::CheckUpdates';
subcommand run               => 'AI::SaveTheModels::CLI::Cmd::Run';
subcommand list              => 'AI::SaveTheModels::CLI::Cmd::List';
subcommand size              => 'AI::SaveTheModels::CLI::Cmd::Size';
subcommand manifest          => 'AI::SaveTheModels::CLI::Cmd::Manifest';
subcommand 'export-launcher' => 'AI::SaveTheModels::CLI::Cmd::ExportLauncher';
subcommand remove            => 'AI::SaveTheModels::CLI::Cmd::Remove';
subcommand rm                => 'AI::SaveTheModels::CLI::Cmd::Remove';

sub run ($self) {
    print $self->osprey_usage;
    return 0;
}

=head1 NAME

AI::SaveTheModels::CLI - Unified CLI::Osprey root command (stm)

=head1 DESCRIPTION

Dispatches C<stm> subcommands: C<init>, C<doctor>, C<build>, C<pull>,
C<verify>, C<scan>, C<check-updates>, C<run>, C<list>, C<size>, C<manifest>,
C<export-launcher>, and C<remove> (alias C<rm>).

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

package AI::SaveTheModels::CLI::Cmd::ExportLauncher;
# ABSTRACT: Export a standalone zero-dependency run_model.pl launcher script

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Generate a standalone zero-dependency run_model.pl launcher script';

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option out => (
    is     => 'ro',
    format => 's',
    short  => 'o',
    doc    => 'Output path for standalone launcher (default: <dir>/run_model.pl)',
);

sub run ($self) {
    my $app  = $self->build_app;
    my $dest = $app->export_launcher( $self->out );
    print "==> Exported standalone launcher: $dest\n";
    return 0;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::ExportLauncher - stm export-launcher subcommand

=head1 DESCRIPTION

Implements C<stm export-launcher> to emit a self-contained C<run_model.pl>
wired to local engines and C<.installed_catalog.json>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

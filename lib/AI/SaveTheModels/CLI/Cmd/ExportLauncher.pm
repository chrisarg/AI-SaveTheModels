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

#-----------------------------------------------------------------------------
# Purpose : Write a standalone zero-dependency run_model.pl launcher script.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::ExportLauncher instance.
# Returns : 0.
# Throws  : Propagates file-write or catalog errors from export_launcher.
#-----------------------------------------------------------------------------
sub run ($self) {
    my $app  = $self->build_app;
    my $dest = $app->export_launcher( $self->out );
    print "==> Exported standalone launcher: $dest\n";
    return 0;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::ExportLauncher - stm export-launcher subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::ExportLauncher>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm export-launcher [-o|--out ~/local-ai/run_model.pl]

=head1 DESCRIPTION

Implements C<stm export-launcher> to emit a self-contained zero-dependency
C<run_model.pl> wired to local engines and C<.installed_catalog.json>. The
generated launcher enforces strict ASCII port checks (C<\A[0-9]+\z>) and
rejects C<--host>/C<--port> overrides inside catalog flags.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<-o>, C<--out FILE>

String. Output path for standalone launcher (default:
C<< <dir>/run_model.pl >>).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Calls C<< $app->export_launcher( $self->out ) >>, prints the written path, and
returns C<0>.

=back

=head1 DIAGNOSTICS

Propagates filesystem, symlink-refusal, or catalog read errors raised by
L<AI::SaveTheModels/export_launcher>.

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<< <dir>/.installed_catalog.json >>. The exported launcher honors
C<HOST> and C<PORT> at runtime.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

None reported.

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

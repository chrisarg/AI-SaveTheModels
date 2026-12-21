package AI::SaveTheModels::CLI;
# ABSTRACT: Root CLI::Osprey application for the stm command

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc =>
  'SaveTheModels (stm) — Discover, archive, verify, and run open-weight AI models';

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

=for architecture
Root CLI::Osprey command class registering all 14 `stm` subcommand routes
(with `rm` aliased directly to `AI::SaveTheModels::CLI::Cmd::Remove`). Global
options are mixed in via AI::SaveTheModels::CLI::Role::CommonOpts so users can
pass flags either before or after the subcommand name.

=cut

# Register git-style subcommand classes; `rm` is an alias for `remove`.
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

#-----------------------------------------------------------------------------
# Purpose : Print root stm usage summary when invoked without a subcommand.
# Args    : $self - AI::SaveTheModels::CLI instance.
# Returns : 0 (exit status).
# Throws  : None.
#-----------------------------------------------------------------------------
sub run ($self) {
    print $self->osprey_usage;
    return 0;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI - Unified CLI::Osprey root command (stm)

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI> distributed as part of
L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::CLI;

    my $rc = AI::SaveTheModels::CLI->new_with_options->run;

=head1 DESCRIPTION

Dispatches C<stm> subcommands: C<init>, C<doctor>, C<build>, C<pull>,
C<verify>, C<scan>, C<check-updates>, C<run>, C<list>, C<size>, C<manifest>,
C<export-launcher>, and C<remove> (alias C<rm>).

Invoking the root command without a subcommand prints C<CLI::Osprey> usage
text and returns exit code C<0>.

=head1 OPTIONS

Global options are composed from L<AI::SaveTheModels::CLI::Role::CommonOpts>
and include C<-c>/C<--config>, C<--dir>, C<--models-dir>, C<--timeout>,
C<--quiet>, and C<--trust-config>.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cli->run >>

Prints C<< $self->osprey_usage >> to C<STDOUT> and returns C<0>.

=back

=head1 DIAGNOSTICS

None directly. Subcommand diagnostics are documented in each
C<AI::SaveTheModels::CLI::Cmd::*> module and in L<stm>.

=head1 CONFIGURATION AND ENVIRONMENT

See L<stm> and L<AI::SaveTheModels::CLI::Role::CommonOpts> for global options
and environment variables.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts> and
C<AI::SaveTheModels::CLI::Cmd::*>.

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

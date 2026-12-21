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
    default => sub {'all'},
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

#-----------------------------------------------------------------------------
# Purpose : Print a formatted table of configured catalog entries or locally
#           installed models with terminal-safe control-character stripping.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::List instance.
# Returns : 0.
# Throws  : Propagates config or catalog load errors from list_models.
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Query configured or installed model rows.
    my $app  = $self->build_app;
    my $rows = $app->list_models(
        installed => $self->installed ? 1 : 0,
        tiers     => $self->split_csv( $self->tiers ),
        models    => $self->split_csv( $self->models ),
    );

    # Phase 2: Render sanitized table for --installed catalog view.
    if ( $self->installed ) {
        printf "%-24s %-12s %-18s %s\n", 'ID',     'TYPE',   'ENGINE', 'PATH';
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

    # Phase 3: Render sanitized table for configured ai_config.yaml view.
    printf "%-24s %-11s %-12s %-18s %s\n", 'ID',     'TIER',   'KIND',   'ENGINE', 'SOURCE';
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

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::List - stm list subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::List> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm list [--installed] [--tiers sweetspot,rag] [--models qwen3-14b]

=head1 DESCRIPTION

Implements C<stm list> to tabulate configured catalog entries or locally
installed models. All untrusted config and catalog fields are passed through
L<AI::SaveTheModels::Security/sanitize_print> to strip C0, C1, and Unicode
Bidi override/isolate sequences before writing to the terminal.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--tiers LIST>

String. Comma-separated model tiers to list (default: C<all>).

=item C<--models LIST>

String. Comma-separated model IDs to list (overrides C<--tiers>).

=item C<--installed>

Boolean flag (default: off). List locally installed models from
C<< <dir>/.installed_catalog.json >>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Calls C<< $app->list_models >>, prints an aligned sanitized table to C<STDOUT>,
and returns C<0>.

=back

=head1 DIAGNOSTICS

Propagates config parsing, YAML complexity limit, or catalog read errors from
L<AI::SaveTheModels/list_models>.

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<ai_config.yaml> (default mode) or C<< <dir>/.installed_catalog.json >>
(C<--installed> mode).

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>,
L<AI::SaveTheModels::Security>.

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

package AI::SaveTheModels::CLI::Cmd::CheckUpdates;
# ABSTRACT: Compare cataloged remote repositories against local downloaded model weights

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc =>
  'Check cataloged repositories for missing, truncated, or changed remote files';

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub {'all'},
    doc     => 'Comma-separated tiers to check (default: all)',
);

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated model IDs to check',
);

#-----------------------------------------------------------------------------
# Purpose : Compare remote repository file lists against local files under
#           --models-dir and print any missing, truncated, or changed entries.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::CheckUpdates instance.
# Returns : 0 (always succeeds after reporting warnings and detected diffs).
# Throws  : Propagates fatal errors from AI::SaveTheModels::check_updates.
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Query remote repositories for presence and byte-size diffs.
    my $app = $self->build_app;
    my $res = $app->check_updates(
        tiers  => $self->split_csv( $self->tiers ),
        models => $self->split_csv( $self->models ),
    );

    # Phase 2: Emit any non-fatal warnings and tabulate detected updates.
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

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::CheckUpdates - stm check-updates subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::CheckUpdates>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm check-updates [--tiers sweetspot] [--models qwen3-14b]

=head1 DESCRIPTION

Implements C<stm check-updates> to compare remote repository file lists against
local weight files under C<--models-dir>, reporting missing, truncated, or
byte-size-changed files without downloading weights.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--tiers LIST>

String. Comma-separated tiers to check (default: C<all>).

=item C<--models LIST>

String. Comma-separated model IDs to check (overrides C<--tiers>).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Invokes C<< $app->check_updates >>, emits any warnings to C<STDERR>, prints
per-model update diffs to C<STDOUT>, and returns C<0>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<WARN: E<lt>messageE<gt>>

Non-fatal warning emitted when an individual repository cannot be queried.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads model definitions from C<ai_config.yaml> (see C<--config>) and inspects
local files under C<--models-dir>. Honors C<HF_TOKEN> via
L<AI::SaveTheModels::HTTP> when querying Hugging Face endpoints.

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

Comparison checks file presence and byte sizes rather than computing full
SHA256 digests; use C<stm verify> for cryptographic verification.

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

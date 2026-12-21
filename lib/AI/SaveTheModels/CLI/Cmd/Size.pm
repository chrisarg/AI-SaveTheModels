package AI::SaveTheModels::CLI::Cmd::Size;
# ABSTRACT: Dry-run exact file count and byte accounting for selected models

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc =>
  'Query exact file counts and byte totals for selected models without downloading';

use AI::SaveTheModels::UI::Progress;

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub {'all'},
    doc     => 'Comma-separated model tiers to measure (default: all)',
);

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated specific model IDs to measure',
);

#-----------------------------------------------------------------------------
# Purpose : Query and tabulate exact remote file counts and byte totals for
#           selected models without downloading weights.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Size instance.
# Returns : 0 if all selected models were measured cleanly, 1 if any failed.
# Throws  : Propagates config errors from AI::SaveTheModels::measure_size.
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Measure remote file trees for selected tiers/models.
    my $app = $self->build_app;
    my $res = $app->measure_size(
        tiers  => $self->split_csv( $self->tiers ),
        models => $self->split_csv( $self->models ),
    );

    # Phase 2: Render per-model and aggregate totals, plus any errors.
    printf "%-26s %-11s %7s %12s\n", 'ID',     'TIER',   'FILES', 'SIZE';
    printf "%-26s %-11s %7s %12s\n", '-' x 26, '-' x 11, '-' x 7, '-' x 12;
    for my $r ( @{ $res->{models} } ) {
        printf "%-26s %-11s %7d %12s\n", $r->{id}, $r->{tier}, $r->{files},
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

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Size - stm size subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Size> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm size [--tiers sweetspot,rag] [--models qwen3-14b]

=head1 DESCRIPTION

Implements C<stm size> for dry-run byte and file-count accounting across
configured models. Remote file sizes are validated as strictly non-negative
ASCII integers.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--tiers LIST>

String. Comma-separated model tiers to measure (default: C<all>).

=item C<--models LIST>

String. Comma-separated specific model IDs to measure (overrides C<--tiers>).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Calls C<< $app->measure_size >>, prints per-model and total byte counts, warns
on any measurement failures, and returns C<0> or C<1>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<WARN: Failed to measure 'E<lt>idE<gt>': E<lt>errorE<gt>>

Emitted for each model whose remote metadata could not be queried; causes exit
code C<1>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<ai_config.yaml> and honors C<HF_TOKEN> via L<AI::SaveTheModels::HTTP>
when querying Hugging Face endpoints.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>,
L<AI::SaveTheModels::UI::Progress>.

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

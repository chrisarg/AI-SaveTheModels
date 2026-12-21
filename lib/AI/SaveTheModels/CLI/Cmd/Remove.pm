package AI::SaveTheModels::CLI::Cmd::Remove;
# ABSTRACT: Remove installed model weights, quantizations, partial downloads, orphans, or engines

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc =>
  'Safely remove local model weights, quantizations, .part files, orphans, or engines';

use AI::SaveTheModels::UI::Progress;

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated model IDs to remove',
);

option tiers => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated model tiers to remove',
);

option quant => (
    is     => 'ro',
    format => 's',
    doc    => 'Case-insensitive GGUF quantization substring to prune within --models/--tiers',
);

option keep_default_quant => (
    is  => 'ro',
    doc =>
      'Prune all non-default GGUF quantizations within --models/--tiers (keeps sharded default + mmproj/aux)',
);

option parts => (
    is  => 'ro',
    doc => 'Remove incomplete *.part download staging files (global or scoped to --models/--tiers)',
);

option orphans => (
    is  => 'ro',
    doc => 'Remove unconfigured subdirectories in --models-dir absent from ai_config.yaml',
);

option engines => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated engine IDs (or python-default) to remove',
);

option build_only => (
    is  => 'ro',
    doc => 'Remove only engine build directory (build/ or target/) while keeping cloned source',
);

option include_archives => (
    is  => 'ro',
    doc => 'Also delete offline archived engine source/release tarballs in <dir>/archives/',
);

option from_config => (
    is  => 'ro',
    doc => 'Also excise removed models/engines from ai_config.yaml (preserving comments)',
);

option dry_run => (
    is  => 'ro',
    doc => 'Preview exact paths and bytes to be freed without deleting anything',
);

option yes => (
    is    => 'ro',
    short => 'y',
    doc   => 'Skip interactive confirmation prompt (required for non-TTY scripts)',
);

=for architecture
Two-phase safe deletion workflow (`plan_remove` followed by `remove`). Phase 1
builds a side-effect-free removal plan enumerating exact paths, byte counts,
and optional `--from-config` YAML excisions; Phase 2 refuses non-TTY execution
without `--yes`, prompts `[y/N]` interactively on TTYs, and delegates anchored
deletion (never recursing into or chmod-ing symlinks) to
`AI::SaveTheModels::Remover`. Even when the plan has zero filesystem items,
`remove` is invoked so stale ledger or catalog references can self-heal.

=cut

#-----------------------------------------------------------------------------
# Purpose : Plan, preview, interactively confirm, and execute safe removal of
#           models, quantizations, .part files, orphans, or engines.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Remove instance.
# Returns : 0 on success, no-op, dry-run, or user abort; 2 when refusing
#           non-TTY deletion without --yes; otherwise exit_code from remove().
# Throws  : Propagates validation errors from plan_remove (e.g. --tiers all)
#           or lock/config errors from remove().
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Build side-effect-free removal plan and emit skip/external notices.
    my $app  = $self->build_app;
    my $plan = $app->plan_remove(
        models             => $self->split_csv( $self->models ),
        tiers              => $self->split_csv( $self->tiers ),
        quant              => $self->quant,
        keep_default_quant => $self->keep_default_quant ? 1 : 0,
        parts              => $self->parts              ? 1 : 0,
        orphans            => $self->orphans            ? 1 : 0,
        engines            => $self->split_csv( $self->engines ),
        build_only         => $self->build_only       ? 1 : 0,
        include_archives   => $self->include_archives ? 1 : 0,
        from_config        => $self->from_config      ? 1 : 0,
    );

    for my $n ( @{ $plan->{external_notices} } ) {
        print "==> [NOTICE] $n\n";
    }
    for my $nf ( @{ $plan->{not_found} } ) {
        print "==> [SKIP] $nf\n";
    }

    my @items = @{ $plan->{items} };
    my $has_cfg
      = $plan->{from_config}
      && ( @{ $plan->{config_model_ids} } || @{ $plan->{config_engine_ids} } )
      && -f $self->effective_config;

    # NOTE: Invoke execute even when nothing matches on disk so stale ledger
    # or catalog references are pruned idempotently.
    if ( !@items && !$has_cfg ) {
        # Run execute anyway in case stale ledger/catalog references exist (idempotent self-heal)
        $app->remove( plan => $plan );
        print "==> Nothing to remove.\n";
        return 0;
    }

    # Phase 2: Display planned paths, byte savings, and optional config excision.
    if (@items) {
        print $self->dry_run
          ? "=== Dry-Run Removal Preview (no files will be deleted) ===\n"
          : "=== Planned Removals ===\n";
        for my $it (@items) {
            printf "  [%-14s] %10s (%d file%s)  %s\n",
              $it->{kind},
              AI::SaveTheModels::UI::Progress->fmt_size( $it->{bytes} ),
              $it->{files},
              ( $it->{files} == 1 ? '' : 's' ),
              $it->{path};
        }
        printf "==> Total to reclaim: %s across %d file(s)\n",
          AI::SaveTheModels::UI::Progress->fmt_size( $plan->{total_bytes} ),
          $plan->{total_files};
    }

    if ($has_cfg) {
        my @all_cfg = ( @{ $plan->{config_model_ids} }, @{ $plan->{config_engine_ids} } );
        print "==> Config excision (--from-config): "
          . join( ', ', @all_cfg )
          . ' from '
          . $self->effective_config . "\n";
    }

    if ( $self->dry_run ) {
        for my $w ( @{ $plan->{warnings} } ) {
            print "NOTE: $w\n";
        }
        return 0;
    }

    # Phase 3: Enforce explicit --yes on non-TTY terminals or prompt interactively.
    # DEFENSIVE: Require both STDIN and STDOUT to be TTYs so piped invocations
    # cannot silently consume confirmation prompts.
    if ( !$self->yes ) {
        if ( !( -t *STDIN && -t *STDOUT ) ) {
            warn
              "ERROR: Refusing destructive removal on non-interactive terminal without --yes (or use --dry-run).\n";
            return 2;
        }
        print 'Proceed with deletion? [y/N]: ';
        STDOUT->flush if STDOUT->can('flush');
        my $ans = readline(*STDIN);
        if ( !defined($ans) || $ans !~ /\A\s*y(?:es)?\s*\z/i ) {
            print "==> Aborted (no files deleted).\n";
            return 0;
        }
    }

    # Phase 4: Execute anchored deletion and report freed space and any errors.
    my $res = $app->remove( plan => $plan );

    if ( $res->{config_removed}{changed} ) {
        my @rm_all = (
            @{ $res->{config_removed}{removed_models} },
            @{ $res->{config_removed}{removed_engines} },
        );
        print '==> Removed from ' . $self->effective_config . ': ' . join( ', ', @rm_all ) . "\n";
    }

    for my $w ( @{ $res->{warnings} } ) {
        warn "NOTE: $w\n";
    }

    if ( @{ $res->{errors} } ) {
        warn "WARNING: Some paths could not be removed:\n";
        for my $e ( @{ $res->{errors} } ) {
            warn "  - $e->{path}: $e->{error}\n";
        }
    }

    printf "==> Removed %d file(s), freed %s.\n",
      $res->{deleted_files},
      AI::SaveTheModels::UI::Progress->fmt_size( $res->{freed_bytes} );

    return $res->{exit_code};
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Remove - stm remove / stm rm subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Remove>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm remove --models qwen3-14b --keep-default-quant --dry-run
    stm rm --orphans --dry-run
    stm remove --parts --yes
    stm remove --engines llama.cpp --build-only

=head1 DESCRIPTION

Implements C<stm remove> (alias C<stm rm>) with interactive confirmation,
C<--dry-run> previews, C<--yes> non-interactive execution, per-quantization
pruning, C<.part> and C<--orphans> cleanup, engine/venv removal, and optional
comment-preserving C<--from-config> YAML excision. Never offers a bare C<--all>
flag.

Directory deletion uses single-pass anchored traversal that checks C<lstat>
immediately before every action and never recurses into or calls C<chmod> on
symbolic links.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--models LIST>

String. Comma-separated model IDs to remove.

=item C<--tiers LIST>

String. Comma-separated explicit model tiers to remove (C<all> is rejected).

=item C<--quant PATTERN>

String. Case-insensitive GGUF quantization substring to prune within
C<--models>/C<--tiers>.

=item C<--keep-default-quant>

Boolean flag (default: off). Prune all non-default GGUF quantizations within
C<--models>/C<--tiers>, keeping sharded default groups plus C<mmproj> and
auxiliary weights.

=item C<--parts>

Boolean flag (default: off). Remove incomplete C<*.part> download staging files
(global or scoped to C<--models>/C<--tiers>).

=item C<--orphans>

Boolean flag (default: off). Remove unconfigured subdirectories in
C<--models-dir> absent from C<ai_config.yaml>.

=item C<--engines LIST>

String. Comma-separated engine IDs (or C<python-default>) to remove. Refuses
C<alien>/C<system_tool> deletion with uninstall hints.

=item C<--build-only>

Boolean flag (default: off). Remove only engine build directory (C<build/> or
C<target/>, or C<.build_ok> for Make) while keeping cloned source.

=item C<--include-archives>

Boolean flag (default: off). Also delete offline archived engine source/release
tarballs in C<< <dir>/archives/ >> and prune C<engines_manifest.json>.

=item C<--from-config>

Boolean flag (default: off). Also excise removed whole models/engines from
C<ai_config.yaml> (preserving comments and line endings).

=item C<--dry-run>

Boolean flag (default: off). Preview exact paths and bytes to be freed without
deleting anything.

=item C<-y>, C<--yes>

Boolean flag (default: off). Skip interactive C<[y/N]> confirmation prompt
(required for non-TTY scripts).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Runs the two-phase plan/confirm/execute workflow and returns C<0>, C<2>, or
C<< $res->{exit_code} >>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing destructive removal on non-interactive terminal without --yes (or use --dry-run).>

Returned with exit code C<2> when C<STDIN> or C<STDOUT> is not a TTY and
C<--yes> was omitted.

=item C<WARNING: Some paths could not be removed:>

Printed when one or more planned paths could not be unlinked.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Acquires locks on C<< <models-dir>/.stm.lock >>,
C<< <dir>/.stm.base.lock >>, and C<ai_config.yaml.lock> (for
C<--from-config>) in canonical sorted order.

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

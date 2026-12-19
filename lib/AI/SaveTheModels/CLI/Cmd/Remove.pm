package AI::SaveTheModels::CLI::Cmd::Remove;
# ABSTRACT: Remove installed model weights, quantizations, partial downloads, orphans, or engines

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Safely remove local model weights, quantizations, .part files, orphans, or engines';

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
    doc => 'Prune all non-default GGUF quantizations within --models/--tiers (keeps sharded default + mmproj/aux)',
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

sub run ($self) {
    my $app  = $self->build_app;
    my $plan = $app->plan_remove(
        models             => $self->split_csv( $self->models ),
        tiers              => $self->split_csv( $self->tiers ),
        quant              => $self->quant,
        keep_default_quant => $self->keep_default_quant ? 1 : 0,
        parts              => $self->parts ? 1 : 0,
        orphans            => $self->orphans ? 1 : 0,
        engines            => $self->split_csv( $self->engines ),
        build_only         => $self->build_only ? 1 : 0,
        include_archives   => $self->include_archives ? 1 : 0,
        from_config        => $self->from_config ? 1 : 0,
    );

    for my $n ( @{ $plan->{external_notices} } ) {
        print "==> [NOTICE] $n\n";
    }
    for my $nf ( @{ $plan->{not_found} } ) {
        print "==> [SKIP] $nf\n";
    }

    my @items    = @{ $plan->{items} };
    my $has_cfg  = $plan->{from_config}
      && ( @{ $plan->{config_model_ids} } || @{ $plan->{config_engine_ids} } )
      && -f $self->effective_config;

    if ( !@items && !$has_cfg ) {
        # Run execute anyway in case stale ledger/catalog references exist (idempotent self-heal)
        $app->remove( plan => $plan );
        print "==> Nothing to remove.\n";
        return 0;
    }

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
          . join( ', ', @all_cfg ) . ' from ' . $self->effective_config . "\n";
    }

    if ( $self->dry_run ) {
        for my $w ( @{ $plan->{warnings} } ) {
            print "NOTE: $w\n";
        }
        return 0;
    }

    if ( !$self->yes ) {
        if ( !( -t *STDIN && -t *STDOUT ) ) {
            warn "ERROR: Refusing destructive removal on non-interactive terminal without --yes (or use --dry-run).\n";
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

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Remove - stm remove / stm rm subcommand

=head1 DESCRIPTION

Implements C<stm remove> (alias C<stm rm>) with interactive confirmation,
C<--dry-run> previews, C<--yes> non-interactive execution, per-quantization
pruning, C<.part> and C<--orphans> cleanup, engine/venv removal, and optional
comment-preserving C<--from-config> YAML excision.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

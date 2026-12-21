package AI::SaveTheModels::CLI::Role::CommonOpts;
# ABSTRACT: Shared global CLI options role for stm and its subcommands

use v5.36;

# VERSION

use Moo::Role;
use CLI::Osprey;

use AI::SaveTheModels;
use AI::SaveTheModels::Platform qw(default_base_dir default_models_dir);

option config => (
    is     => 'ro',
    format => 's',
    short  => 'c',
    doc    => 'Path to ai_config.yaml (default: ai_config.yaml)',
);

option dir => (
    is     => 'ro',
    format => 's',
    doc    => 'Base installation directory for engines and catalog (default: ~/local-ai)',
);

option models_dir => (
    is     => 'ro',
    format => 's',
    doc    => 'Directory for downloaded model weights (default: <dir>/models)',
);

option timeout => (
    is     => 'ro',
    format => 'i',
    doc    => 'Network stall/request timeout in seconds (default: 120)',
);

option quiet => (
    is  => 'ro',
    doc => 'Suppress non-essential progress output',
);

option trust_config => (
    is  => 'ro',
    doc => 'Allow config-defined build script flags, sensitive env overrides, URL pip packages, and external Generic binaries',
);

sub _opt_or_parent ( $self, $attr, $default = undef ) {
    my $val = $self->$attr;
    return $val if defined $val;
    if ( $self->can('parent_command') && defined $self->parent_command ) {
        my $p = $self->parent_command;
        if ( $p->can($attr) && defined $p->$attr ) {
            return $p->$attr;
        }
    }
    return $default;
}

sub effective_config ($self) {
    return $self->_opt_or_parent( 'config', 'ai_config.yaml' );
}

sub effective_dir ($self) {
    return $self->_opt_or_parent( 'dir', default_base_dir() );
}

sub effective_models_dir ($self) {
    my $md = $self->_opt_or_parent('models_dir');
    return defined $md ? $md : default_models_dir( $self->effective_dir );
}

sub effective_timeout ($self) {
    return $self->_opt_or_parent( 'timeout', 120 );
}

sub effective_quiet ($self) {
    return $self->_opt_or_parent( 'quiet', 0 ) ? 1 : 0;
}

sub effective_trust_config ($self) {
    return $self->_opt_or_parent( 'trust_config', 0 ) ? 1 : 0;
}

sub build_app ( $self, %extra ) {
    return AI::SaveTheModels->new(
        config_file  => $self->effective_config,
        base_dir     => $self->effective_dir,
        models_dir   => $self->effective_models_dir,
        timeout      => $self->effective_timeout,
        quiet        => $self->effective_quiet,
        trust_config => $self->effective_trust_config,
        %extra,
    );
}

sub split_csv ( $self, $str ) {
    return [] unless defined $str && length $str;
    return [ grep { length } split /\s*,\s*/, $str ];
}

=head1 NAME

AI::SaveTheModels::CLI::Role::CommonOpts - Shared CLI options across stm subcommands

=head1 DESCRIPTION

Provides C<--config>, C<--dir>, C<--models-dir>, C<--timeout>, and C<--quiet>
so users can supply global flags either before or after any C<stm> subcommand.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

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
    doc =>
      'Allow config-defined build script flags, sensitive env overrides, URL pip packages, and external Generic binaries',
);

=for architecture
Shared Moo::Role composed into both AI::SaveTheModels::CLI and every
subcommand class under AI::SaveTheModels::CLI::Cmd::*. Because CLI::Osprey
binds options separately on the root command and on subcommands, each
`effective_*` accessor inspects `$self` first and falls back to
`parent_command`, allowing users to supply global flags either before
(`stm --quiet pull`) or after (`stm pull --quiet`) the subcommand name.

=cut

#-----------------------------------------------------------------------------
# Purpose : Resolve an option value from the current command, falling back to
#           the parent CLI::Osprey command object and then a supplied default.
# Args    : $self    - Consumer instance of CommonOpts.
#           $attr    - Option attribute name to inspect.
#           $default - Fallback value when neither command sets $attr (undef).
# Returns : Option value from child, parent_command, or $default.
# Throws  : None.
#-----------------------------------------------------------------------------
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

# Effective global option resolvers (subcommand overrides root command).
sub effective_config  ($self) { return $self->_opt_or_parent( 'config',  'ai_config.yaml' ); }
sub effective_dir     ($self) { return $self->_opt_or_parent( 'dir',     default_base_dir() ); }
sub effective_timeout ($self) { return $self->_opt_or_parent( 'timeout', 120 ); }
sub effective_quiet        ($self) { return $self->_opt_or_parent( 'quiet', 0 ) ? 1 : 0; }
sub effective_trust_config ($self) { return $self->_opt_or_parent( 'trust_config', 0 ) ? 1 : 0; }

sub effective_models_dir ($self) {
    my $md = $self->_opt_or_parent('models_dir');
    return defined $md ? $md : default_models_dir( $self->effective_dir );
}

#-----------------------------------------------------------------------------
# Purpose : Instantiate AI::SaveTheModels populated with resolved global flags.
# Args    : $self  - Consumer instance of CommonOpts.
#           %extra - Additional constructor overrides passed through verbatim.
# Returns : AI::SaveTheModels instance.
# Throws  : Propagates constructor validation errors from AI::SaveTheModels.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Split a comma-separated option string into trimmed non-empty items.
# Args    : $self - Consumer instance of CommonOpts.
#           $str  - Comma-separated string or undef.
# Returns : ArrayRef of non-empty values (empty ArrayRef if undef or blank).
# Throws  : None.
#-----------------------------------------------------------------------------
sub split_csv ( $self, $str ) {
    return [] unless defined $str && length $str;
    return [ grep {length} split /\s*,\s*/, $str ];
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Role::CommonOpts - Shared CLI options across stm subcommands

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Role::CommonOpts>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    package AI::SaveTheModels::CLI::Cmd::Example;
    use Moo;
    use CLI::Osprey;
    with 'AI::SaveTheModels::CLI::Role::CommonOpts';

    sub run ($self) {
        my $app = $self->build_app;
        ...
    }

=head1 DESCRIPTION

Provides global C<CLI::Osprey> options so users can supply shared flags either
before or after any C<stm> subcommand. Subcommand-level values take precedence
over parent-command values.

=head1 OPTIONS

=over 4

=item C<-c>, C<--config FILE>

String. Path to C<ai_config.yaml> (default: C<ai_config.yaml>).

=item C<--dir PATH>

String. Base installation directory for engines and catalog (default:
C<~/local-ai> on POSIX, C<%USERPROFILE%\local-ai> on Windows).

=item C<--models-dir PATH>

String. Directory for downloaded model weights and C<.verified_hashes.json>
(default: C<< <dir>/models >>).

=item C<--timeout SEC>

Integer. Network stall/request timeout in seconds (default: C<120>).

=item C<--quiet>

Boolean flag (default: off). Suppress non-essential progress output.

=item C<--trust-config>

Boolean flag (default: off). Allow config-defined build script flags,
sensitive environment variable overrides, URL/VCS/local-path Python package
specs, and C<system_tool>, path-qualified, or out-of-tree C<Generic> engine
binaries.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<effective_config>, C<effective_dir>, C<effective_models_dir>, C<effective_timeout>, C<effective_quiet>, C<effective_trust_config>

Return the resolved value for each global option, checking the subcommand
first, then C<parent_command>, and finally the default.

=item C<< $cmd->build_app(%extra) >>

Constructs and returns an L<AI::SaveTheModels> instance using the resolved
global options plus any C<%extra> arguments.

=item C<< $cmd->split_csv($str) >>

Splits a comma-separated string on C</\s*,\s*/>, returning an arrayref of
non-empty entries (or C<[]> when C<$str> is undefined or empty).

=back

=head1 DIAGNOSTICS

None directly; validation errors are raised by L<AI::SaveTheModels>.

=head1 CONFIGURATION AND ENVIRONMENT

None directly. Global options populate L<AI::SaveTheModels> attributes.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo::Role>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels>, L<AI::SaveTheModels::Platform>.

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

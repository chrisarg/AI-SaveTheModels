package AI::SaveTheModels::Engine::Generic;
# ABSTRACT: Declarative YAML-only generic inference engine driver

use v5.36;

# VERSION

use Moo;
use Cwd qw(realpath);
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform         qw(find_tool is_win);
use AI::SaveTheModels::Security         qw(
  assert_safe_cmd_args
  parse_model_flags
  sanitize_print
  validate_host
  validate_port
);

with 'AI::SaveTheModels::Role::Engine';

=for security
Declarative `Generic` configs are untrusted by default (`SEC-03`): `system_tool`
execution, path-qualified `binary` names (containing `/`, `\`, or `:`), silent
`PATH` fallback for non-`system_tool` engines, and binaries resolving outside
`<base_dir>/<id>` (except `builder: alien`) are all blocked unless
`trust_config => 1` (`--trust-config`) is explicitly enabled. Placeholder
expansion in `launch_template` runs in a single regex pass so literal tokens
such as `{host}` or `{port}` appearing inside resolved model paths are never
double-substituted.

=cut

# Role::Engine canonical driver identifier accessor.
sub driver_name ($self) { return 'Generic'; }

#-----------------------------------------------------------------------------
# Purpose : Verify that `$path` resolves via `realpath` strictly inside or equal
#           to `$dir`, normalizing Windows extended-length prefixes and case.
# Args    : $path - Candidate executable path.
#           $dir  - Trusted parent directory path.
# Returns : Boolean (1 if contained, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub _path_is_within_dir ( $path, $dir ) {
    return 0 unless defined($path) && defined($dir) && -d $dir;
    my $real_dir  = realpath($dir);
    my $real_path = realpath($path);
    return 0 unless defined($real_dir) && defined($real_path);
    if ( is_win() ) {
        for ( $real_dir, $real_path ) {
            s{\\}{/}g;
            s{\A//\?/unc/}{//}i;    # Normalize Win32 UNC extended-length prefix
            s{\A//\?/}{};           # Normalize Win32 local extended-length prefix
            s{([^:])/+\z}{$1};
            $_ = lc($_);
        }
    }
    else {
        s{(.)/+\z}{$1} for ( $real_dir, $real_path );
    }
    my $pfx = ( $real_dir =~ m{/\z} ) ? $real_dir : "$real_dir/";
    return ( $real_path eq $real_dir || index( $real_path, $pfx ) == 0 ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Resolve the executable path for a declarative `Generic` engine
#           respecting `trust_config` path-qualification and PATH policies.
# Args    : $self        - AI::SaveTheModels::Engine::Generic instance.
#           $spec        - Engine specification object.
#           $base_dir    - Managed engine base directory.
#           $binary_name - Optional executable name override.
#           %opts        - Optional named arguments:
#                          trust_config => Bool (allow path-qualified / PATH fallback)
# Returns : Executable path string, or undef if not found or blocked.
# Throws  : None.
#-----------------------------------------------------------------------------
sub resolve_binary ( $self, $spec, $base_dir, $binary_name = undef, %opts ) {
    my $target = $binary_name || $spec->binary || $spec->id;

    # Security invariant (SEC-03): Reject path-qualified binaries in untrusted configs
    # unless --trust-config is explicitly enabled.
    return if !$opts{trust_config} && defined($target) && $target =~ m{[\\/:]};

    if ( $spec->builder eq 'alien' ) {
        my $alien = AI::SaveTheModels::Builder::Alien->new;
        my $p     = $alien->resolve_alien_binary( $spec, $target );
        return $p if defined $p;
    }

    if ( $spec->builder eq 'system_tool' ) {
        return find_tool($target);
    }

    my $eng_dir = File::Spec->catdir( $base_dir, $spec->id );
    for my $dir ( File::Spec->catdir( $eng_dir, 'build' ), $eng_dir ) {
        my $p = resolve_build_binary( $dir, $target );
        return $p if defined $p;
    }

    # Security invariant (SEC-03): Do not silently fall back to arbitrary PATH binaries
    # for non-system_tool Generic engines unless --trust-config is enabled.
    return find_tool($target) if $opts{trust_config};
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Check whether a runnable binary can be resolved for the engine.
# Args    : $self     - AI::SaveTheModels::Engine::Generic instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if resolved, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Construct a shell-free argv array for a declarative `Generic` engine
#           using single-pass `launch_template` placeholder substitution.
# Args    : $self            - AI::SaveTheModels::Engine::Generic instance.
#           $spec            - Engine specification object.
#           $model_spec      - Model specification object.
#           $installed_entry - Installed catalog entry HashRef.
#           $base_dir        - Managed engine base directory.
#           %opts            - Optional `trust_config`, `host`, `port`, `extra_args`.
# Returns : Validated argv ArrayRef.
# Throws  : Dies if `system_tool`/path-qualified/out-of-tree binary lacks
#           `trust_config`, binary is missing, host/port/flags fail validation,
#           or final args fail `assert_safe_cmd_args`.
#-----------------------------------------------------------------------------
sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    my $trust = $opts{trust_config} ? 1 : 0;

    # Phase 1: Enforce untrusted-config binary execution restrictions.
    # Security invariant (SEC-03): Require explicit --trust-config before executing
    # arbitrary system_tool or path-qualified binaries via declarative Generic configs.
    if ( $spec->builder eq 'system_tool' && !$trust ) {
        die "ERROR: Generic engine '"
          . sanitize_print( $spec->id )
          . "' uses 'system_tool' execution which requires --trust-config.\n";
    }
    if ( !$trust && defined( $spec->binary ) && $spec->binary =~ m{[\\/:]} ) {
        die "ERROR: Generic engine '"
          . sanitize_print( $spec->id )
          . "' specifies a path-qualified binary which requires --trust-config.\n";
    }

    my $exe = $self->resolve_binary( $spec, $base_dir, undef, trust_config => $trust )
      or die "ERROR: Binary not found for generic engine '" . $spec->id . "'.\n";

    if ( !$trust && $spec->builder ne 'alien' ) {
        my $eng_dir = File::Spec->catdir( $base_dir, $spec->id );
        if ( !_path_is_within_dir( $exe, $eng_dir ) ) {
            die "ERROR: Generic engine '"
              . sanitize_print( $spec->id )
              . "' binary resolves outside managed engine directory (pass --trust-config to allow).\n";
        }
    }

    # Phase 2: Resolve model path, network binding, and parsed model flags.
    my $model_path = $installed_entry->{default} // '';
    my $model_dir  = $installed_entry->{dir}     // $model_path;
    my $host       = validate_host( $opts{host}                   // $ENV{HOST} );
    my $port       = validate_port( $opts{port}                   // $ENV{PORT} );
    my @flags      = parse_model_flags( $installed_entry->{flags} // $model_spec->flags // '' );
    my @extra      = @{ $opts{extra_args}                         // [] };

    # Phase 3: Expand launch_template (or default argv) with single-pass substitution.
    my @tpl = @{ $spec->launch_template };
    if ( !@tpl ) {
        my @cmd = ( $exe, $model_path, @flags, @extra );
        assert_safe_cmd_args(@cmd);
        return \@cmd;
    }

    # Security invariant (SEC-03): Perform single-pass placeholder expansion so literal
    # "{host}"/"{port}" substrings inside resolved paths are never double-substituted.
    my %vars = (
        binary     => $exe,
        model_path => $model_path,
        model_dir  => $model_dir,
        host       => $host,
        port       => "$port",
    );

    my @cmd;
    for my $tok (@tpl) {
        if ( $tok eq '{flags}' ) {
            push @cmd, @flags;
            next;
        }
        if ( $tok eq '{extra_args}' ) {
            push @cmd, @extra;
            next;
        }
        my $val = $tok;
        $val =~ s/\{(binary|model_path|model_dir|host|port)\}/$vars{$1}/g;
        push @cmd, $val;
    }

    assert_safe_cmd_args(@cmd);
    return \@cmd;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Engine::Generic - Declarative YAML-only engine driver

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Engine::Generic> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Engine::Generic;

    my $driver = AI::SaveTheModels::Engine::Generic->new;
    my $cmd    = $driver->build_launch_cmd(
        $engine_spec,
        $model_spec,
        $installed_entry,
        $engines_dir,
        host         => '127.0.0.1',
        port         => 8080,
        trust_config => 0,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Engine::Generic> implements
L<AI::SaveTheModels::Role::Engine> so users can wire arbitrary inference
binaries purely through C<ai_config.yaml> via C<launch_template> token
substitution (C<{binary}>, C<{model_path}>, C<{model_dir}>, C<{host}>,
C<{port}>, C<{flags}>, C<{extra_args}>) without writing Perl code or invoking
a shell.

Under default untrusted-config hardening (C<SEC-03>):

=over 4

=item *

C<builder: system_tool> execution, path-qualified C<binary> names (containing
C</>, C<\>, or C<:>), silent C<PATH> fallback for non-C<system_tool> engines,
and executables resolving outside C<E<lt>base_dirE<gt>/E<lt>idE<gt>> (other
than C<builder: alien>) are rejected unless C<< trust_config => 1 >>
(C<--trust-config>) is supplied.

=item *

Placeholder substitution in C<launch_template> runs in a single pass so
literal C<{host}>/C<{port}>/C<{binary}> substrings inside resolved paths are
never expanded twice.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $driver->driver_name >>

Returns C<'Generic'>.

=item C<< $driver->resolve_binary( $spec, $base_dir, $binary_name = undef, %opts ) >>

Resolves the binary from C<Builder::Alien> (if C<builder: alien>),
C<find_tool> (if C<builder: system_tool>), or C<build>/engine directories
under C<$base_dir>. Returns C<undef> for path-qualified targets unless
C<< trust_config => 1 >>, and falls back to C<find_tool> for non-C<system_tool>
engines only when C<< trust_config => 1 >>.

=item C<< $driver->is_installed( $spec, $base_dir ) >>

Returns C<1> if C<resolve_binary> succeeds (with default untrusted policy),
C<0> otherwise.

=item C<< $driver->build_launch_cmd( $spec, $model_spec, $installed_entry, $base_dir, %opts ) >>

Enforces C<trust_config> restrictions, validates C<host>/C<port> and model
flags, expands C<launch_template> (or falls back to
C<[ $exe, $model_path, @flags, @extra ]>), validates arguments with
C<assert_safe_cmd_args>, and returns the argv arrayref.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Generic engine 'E<lt>idE<gt>' uses 'system_tool' execution which requires --trust-config.>

Thrown when running a C<system_tool> Generic engine without C<trust_config>
(C<SEC-03>).

=item C<ERROR: Generic engine 'E<lt>idE<gt>' specifies a path-qualified binary which requires --trust-config.>

Thrown when C<< $spec->binary >> contains C</>, C<\>, or C<:> without
C<trust_config> (C<SEC-03>).

=item C<ERROR: Generic engine 'E<lt>idE<gt>' binary resolves outside managed engine directory (pass --trust-config to allow).>

Thrown when the resolved executable's C<realpath> lies outside
C<E<lt>base_dirE<gt>/E<lt>idE<gt>> without C<trust_config> (C<SEC-03>).

=item C<ERROR: Binary not found for generic engine 'E<lt>idE<gt>'.>

Thrown when C<resolve_binary> returns C<undef>.

=item C<ERROR: Unbalanced quotes in model flags: '...'>

Thrown by L<AI::SaveTheModels::Security/parse_model_flags> when model flags
cannot be parsed cleanly (C<SEC-13>).

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<$ENV{HOST}> and C<$ENV{PORT}> as fallbacks when C<host>/C<port> options
are omitted; both are validated via
L<AI::SaveTheModels::Security/validate_host> and
L<AI::SaveTheModels::Security/validate_port>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Cwd>, L<File::Spec>.

=item *

CPAN modules: L<Moo>.

=item *

Distribution modules: L<AI::SaveTheModels::Builder::Alien>,
L<AI::SaveTheModels::Builder::Command>, L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Role::Engine>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. On Windows, containment checks normalize backslashes,
C<\\?\> / C<\\?\UNC\> extended-length prefixes, and ASCII case.

=head1 BUGS AND LIMITATIONS

Does not pass C<forbid_bind_flags> to C<parse_model_flags> because arbitrary
C<launch_template> engines do not share a universal C<--host>/C<--port> flag
grammar.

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

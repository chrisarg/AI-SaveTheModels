package AI::SaveTheModels::Engine::Strata;
# ABSTRACT: Niko1221/Strata MoE inference engine driver

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform         qw(find_tool);
use AI::SaveTheModels::Security         qw(parse_model_flags validate_host validate_port);

with 'AI::SaveTheModels::Role::Engine';

=for security
Catalog `flags` are parsed with `forbid_bind_flags => 1` and post-`shellwords`
`vars => { host => $host, port => "$port" }` substitution (`SEC-13`), failing
closed on unbalanced quotes, blocking `--host`/`--port` overrides inside
catalog flags, and preventing substituted values from being re-tokenized by
the flag parser.

=cut

# Role::Engine canonical driver identifier accessor.
sub driver_name ($self) { return 'Strata'; }

#-----------------------------------------------------------------------------
# Purpose : Resolve `strata-server`, `strata`, or `strata-cli` across Alien,
#           SystemTool, managed build directories, and system PATH.
# Args    : $self        - AI::SaveTheModels::Engine::Strata instance.
#           $spec        - Engine specification object.
#           $base_dir    - Managed engine base directory.
#           $binary_name - Optional preferred executable name.
# Returns : Executable path string, or undef if not found.
# Throws  : None.
#-----------------------------------------------------------------------------
sub resolve_binary ( $self, $spec, $base_dir, $binary_name = undef ) {
    my @candidates = grep { defined && length }
      ( $binary_name, $spec->binary, 'strata-server', 'strata', 'strata-cli', );

    if ( $spec->builder eq 'alien' ) {
        my $alien = AI::SaveTheModels::Builder::Alien->new;
        for my $t (@candidates) {
            my $p = $alien->resolve_alien_binary( $spec, $t );
            return $p if defined $p;
        }
    }

    my $eng_dir = File::Spec->catdir( $base_dir, $spec->id );
    for my $t (@candidates) {
        if ( $spec->builder eq 'system_tool' ) {
            my $p = find_tool($t);
            return $p if defined $p;
        }
        for my $dir ( File::Spec->catdir( $eng_dir, 'build' ), $eng_dir ) {
            my $p = resolve_build_binary( $dir, $t );
            return $p if defined $p;
        }
    }

    for my $t (@candidates) {
        my $p = find_tool($t);
        return $p if defined $p;
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Check whether a Strata binary can be resolved for this engine.
# Args    : $self     - AI::SaveTheModels::Engine::Strata instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if found, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Build the shell-free argv array for launching a Strata MoE server
#           with post-shellwords `{host}`/`{port}` substitution and bind checks.
# Args    : $self            - AI::SaveTheModels::Engine::Strata instance.
#           $spec            - Engine specification object.
#           $model_spec      - Model specification object.
#           $installed_entry - Installed catalog entry HashRef.
#           $base_dir        - Managed engine base directory.
#           %opts            - Optional `host`, `port`, and `extra_args`.
# Returns : ArrayRef of command arguments.
# Throws  : Dies if binary or model path is missing, host/port fails validation,
#           or model flags have unbalanced quotes or forbidden bind flags.
#-----------------------------------------------------------------------------
sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    # Phase 1: Locate Strata binary and model path.
    my $exe = $self->resolve_binary( $spec, $base_dir )
      or die "ERROR: Strata binary not found for engine '" . $spec->id . "'.\n";

    my $model_path = $installed_entry->{default} // $installed_entry->{dir} // '';
    die "ERROR: Missing Strata model path for '" . $model_spec->id . "'.\n"
      unless length $model_path;

    # Phase 2: Validate bind host/port and parse flags before substitution.
    my $host = validate_host( $opts{host} // $ENV{HOST} );
    my $port = validate_port( $opts{port} // $ENV{PORT} );

    my $raw_flags = $installed_entry->{flags} // $model_spec->flags // '';
    # Security invariant (SEC-13): Parse shellwords before {host}/{port} substitution,
    # fail on unbalanced quotes, and block --host/--port overrides inside catalog flags.
    my @flags = parse_model_flags(
        $raw_flags,
        forbid_bind_flags => 1,
        vars              => { host => $host, port => "$port" },
    );

    # Phase 3: Assemble final argv arrayref with explicit loopback-safe bind flags.
    my @cmd = ( $exe, '--model', $model_path, @flags, '--host', $host, '--port', "$port" );
    push @cmd, @{ $opts{extra_args} // [] };

    return \@cmd;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Engine::Strata - Niko1221/Strata sparse MoE inference engine driver

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Engine::Strata> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Engine::Strata;

    my $driver = AI::SaveTheModels::Engine::Strata->new;
    my $cmd    = $driver->build_launch_cmd(
        $engine_spec,
        $model_spec,
        $installed_entry,
        $engines_dir,
        host => '127.0.0.1',
        port => 8080,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Engine::Strata> implements
L<AI::SaveTheModels::Role::Engine> for Niko1221/Strata sparse MoE inference
engines. It resolves C<strata-server>, C<strata>, or C<strata-cli> across
CMake, Cargo, ReleaseBinary, Alien, and SystemTool installs (with C<PATH>
fallback) and launches pre-packed C<.strata> weights with loopback-by-default
C<HOST>/C<PORT> validation.

Under C<SEC-13>, catalog C<flags> are tokenized with C<parse_model_flags>
before substituting C<{host}>/C<{port}>, failing closed on unbalanced quotes
and rejecting C<--host>/C<--port> inside catalog flags.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $driver->driver_name >>

Returns C<'Strata'>.

=item C<< $driver->resolve_binary( $spec, $base_dir, $binary_name = undef ) >>

Searches C<Builder::Alien> (if C<builder: alien>), C<find_tool> (if
C<builder: system_tool>), managed C<build>/engine directories, and finally
system C<PATH> for C<$binary_name>, C<< $spec->binary >>, C<strata-server>,
C<strata>, and C<strata-cli>.

=item C<< $driver->is_installed( $spec, $base_dir ) >>

Returns C<1> if C<resolve_binary> succeeds, C<0> otherwise.

=item C<< $driver->build_launch_cmd( $spec, $model_spec, $installed_entry, $base_dir, %opts ) >>

Validates C<host>/C<port>, parses flags with C<< forbid_bind_flags => 1 >> and
post-C<shellwords> C<{host}>/C<{port}> substitution, and returns
C<[ $exe, '--model', $model_path, @flags, '--host', $host, '--port', "$port", @extra ]>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Strata binary not found for engine 'E<lt>idE<gt>'.>

Thrown when C<resolve_binary> cannot locate any Strata executable candidate.

=item C<ERROR: Missing Strata model path for 'E<lt>idE<gt>'.>

Thrown when both C<< $installed_entry->{default} >> and
C<< $installed_entry->{dir} >> are empty or undefined.

=item C<ERROR: Unbalanced quotes in model flags: '...'>

Thrown when model C<flags> contain unclosed quotes (C<SEC-13>).

=item C<ERROR: Refusing network bind flag 'E<lt>tokE<gt>' in model flags; use --host/--port or HOST/PORT instead.>

Thrown when catalog C<flags> contain C<--host> or C<--port> (C<SEC-13>).

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<$ENV{HOST}> and C<$ENV{PORT}> as defaults when C<host>/C<port> options
are omitted; both are validated via
L<AI::SaveTheModels::Security/validate_host> and
L<AI::SaveTheModels::Security/validate_port>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Spec>.

=item *

CPAN modules: L<Moo>.

=item *

Distribution modules: L<AI::SaveTheModels::Builder::Alien>,
L<AI::SaveTheModels::Builder::Command>, L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Role::Engine>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

None known.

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

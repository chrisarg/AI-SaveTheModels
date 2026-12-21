package AI::SaveTheModels::Engine::WhisperCpp;
# ABSTRACT: whisper.cpp inference engine driver (whisper-cli / whisper-server)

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
In server mode (`server => 1`, launching `whisper-server`), catalog `flags`
are parsed with `forbid_bind_flags => 1` (`SEC-13`), failing closed on
unbalanced quotes and blocking `--host`/`--port` overrides inside catalog flags
so validated `HOST`/`PORT` loopback defaults cannot be bypassed.

=cut

# Role::Engine canonical driver identifier accessor.
sub driver_name ($self) { return 'WhisperCpp'; }

#-----------------------------------------------------------------------------
# Purpose : Resolve `whisper-cli`, `whisper-server`, or legacy `main` across
#           Alien, SystemTool, managed build directories, and system PATH.
# Args    : $self        - AI::SaveTheModels::Engine::WhisperCpp instance.
#           $spec        - Engine specification object.
#           $base_dir    - Managed engine base directory.
#           $binary_name - Optional preferred executable name (default `'whisper-cli'`).
# Returns : Executable path string, or undef if not found.
# Throws  : None.
#-----------------------------------------------------------------------------
sub resolve_binary ( $self, $spec, $base_dir, $binary_name = 'whisper-cli' ) {
    my @candidates
      = defined($binary_name)
      && length($binary_name)
      ? ( $binary_name, 'whisper-cli', 'whisper-server', 'main' )
      : ( $spec->binary // (), 'whisper-cli', 'whisper-server', 'main' );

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
# Purpose : Check whether a whisper.cpp binary can be resolved for this engine.
# Args    : $self     - AI::SaveTheModels::Engine::WhisperCpp instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if found, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Build the shell-free argv array for launching `whisper-cli` or
#           `whisper-server` with validated flags and server bind settings.
# Args    : $self            - AI::SaveTheModels::Engine::WhisperCpp instance.
#           $spec            - Engine specification object.
#           $model_spec      - Model specification object.
#           $installed_entry - Installed catalog entry HashRef.
#           $base_dir        - Managed engine base directory.
#           %opts            - Optional `server`, `host`, `port`, `extra_args`.
# Returns : ArrayRef of command arguments.
# Throws  : Dies if binary or GGML file is missing, flags have unbalanced quotes
#           or forbidden bind flags in server mode, or host/port is invalid.
#-----------------------------------------------------------------------------
sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    # Phase 1: Locate whisper-server or whisper-cli binary and GGML model file.
    my $want = $opts{server} ? 'whisper-server' : 'whisper-cli';
    my $exe  = $self->resolve_binary( $spec, $base_dir, $want )
      or die "ERROR: '$want' binary not found for engine '" . $spec->id . "'.\n";

    my $model_file = $installed_entry->{default} // '';
    die "ERROR: Missing Whisper GGML file for model '" . $model_spec->id . "'.\n"
      unless length $model_file;

    # Phase 2: Parse flags safely, rejecting bind flags in server mode.
    my $is_server = $opts{server} ? 1 : 0;
    # Security invariant (SEC-13): Reject unbalanced quotes and block --host/--port in
    # catalog flags when running whisper-server.
    my @flags = parse_model_flags( $installed_entry->{flags} // $model_spec->flags // '',
        forbid_bind_flags => $is_server, );
    my @cmd = ( $exe, '-m', $model_file, @flags );

    # Phase 3: Append validated host/port (server mode) and extra args.
    if ( $opts{server} ) {
        my $host = validate_host( $opts{host} // $ENV{HOST} );
        my $port = validate_port( $opts{port} // $ENV{PORT} );
        push @cmd, ( '--host', $host, '--port', "$port" );
    }

    push @cmd, @{ $opts{extra_args} // [] };
    return \@cmd;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Engine::WhisperCpp - whisper.cpp speech-to-text engine driver

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Engine::WhisperCpp>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Engine::WhisperCpp;

    my $driver = AI::SaveTheModels::Engine::WhisperCpp->new;
    my $cmd    = $driver->build_launch_cmd(
        $engine_spec,
        $model_spec,
        $installed_entry,
        $engines_dir,
        server => 1,
        host   => '127.0.0.1',
        port   => 8080,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Engine::WhisperCpp> implements
L<AI::SaveTheModels::Role::Engine> for C<whisper.cpp>. It resolves
C<whisper-cli>, C<whisper-server>, or legacy C<main> executables across Alien,
SystemTool, managed build directories, and C<PATH>, and constructs shell-free
launch commands for GGML Whisper models (including loopback-validated server
mode).

Under C<SEC-13>, C<parse_model_flags> rejects unbalanced quotes and, when
C<< server => 1 >>, blocks C<--host>/C<--port> inside catalog C<flags>.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $driver->driver_name >>

Returns C<'WhisperCpp'>.

=item C<< $driver->resolve_binary( $spec, $base_dir, $binary_name = 'whisper-cli' ) >>

Searches C<Builder::Alien> (if C<builder: alien>), C<find_tool> (if
C<builder: system_tool>), managed C<build>/engine directories, and finally
system C<PATH> for C<$binary_name>, C<whisper-cli>, C<whisper-server>, and
C<main>.

=item C<< $driver->is_installed( $spec, $base_dir ) >>

Returns C<1> if C<resolve_binary> succeeds, C<0> otherwise.

=item C<< $driver->build_launch_cmd( $spec, $model_spec, $installed_entry, $base_dir, %opts ) >>

Constructs the argv arrayref for C<whisper-cli> (default) or C<whisper-server>
(C<< server => 1 >>), appending validated C<--host>/C<--port> in server mode
plus any C<extra_args>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: 'whisper-cli'/'whisper-server' binary not found for engine 'E<lt>idE<gt>'.>

Thrown when C<resolve_binary> cannot locate the requested executable.

=item C<ERROR: Missing Whisper GGML file for model 'E<lt>idE<gt>'.>

Thrown when C<< $installed_entry->{default} >> is empty or undefined.

=item C<ERROR: Unbalanced quotes in model flags: '...'>

Thrown when model C<flags> contain unclosed quotes (C<SEC-13>).

=item C<ERROR: Refusing network bind flag 'E<lt>tokE<gt>' in model flags; use --host/--port or HOST/PORT instead.>

Thrown in server mode when catalog C<flags> contain C<--host> or C<--port>
(C<SEC-13>).

=back

=head1 CONFIGURATION AND ENVIRONMENT

In server mode, reads C<$ENV{HOST}> and C<$ENV{PORT}> as defaults when
C<host>/C<port> options are omitted; both are validated via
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

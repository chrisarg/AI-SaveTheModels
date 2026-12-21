package AI::SaveTheModels::Engine::LlamaCpp;
# ABSTRACT: llama.cpp inference engine driver (llama-server / llama-cli)

use v5.36;

# VERSION

use Moo;
use File::Find qw(find);
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform         qw(find_tool);
use AI::SaveTheModels::Security         qw(parse_model_flags validate_host validate_port);

with 'AI::SaveTheModels::Role::Engine';

=for security
For server launches (`llama-server`, i.e., when `cli` is false), catalog
`flags` are parsed with `forbid_bind_flags => 1` (`SEC-13`), rejecting
unbalanced quotes and blocking `--host`/`--port` overrides inside catalog flags
so `validate_host`/`validate_port` loopback defaults (`127.0.0.1:8080`) cannot
be bypassed silently. `pick_quant` skips symlinks (`!-l $_`) and `mmproj`
projector weights when matching GGUF quantization patterns.

=cut

# Role::Engine canonical driver identifier accessor.
sub driver_name ($self) { return 'LlamaCpp'; }

#-----------------------------------------------------------------------------
# Purpose : Resolve `llama-server` or `llama-cli` across Alien, SystemTool,
#           managed build directories, and system PATH.
# Args    : $self        - AI::SaveTheModels::Engine::LlamaCpp instance.
#           $spec        - Engine specification object.
#           $base_dir    - Managed engine base directory.
#           $binary_name - Preferred executable name (default `'llama-server'`).
# Returns : Executable path string, or undef if not found.
# Throws  : None.
#-----------------------------------------------------------------------------
sub resolve_binary ( $self, $spec, $base_dir, $binary_name = 'llama-server' ) {
    my $target = $binary_name || $spec->binary || 'llama-server';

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

    return find_tool($target);
}

#-----------------------------------------------------------------------------
# Purpose : Check whether either `llama-server` or `llama-cli` is available.
# Args    : $self     - AI::SaveTheModels::Engine::LlamaCpp instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if either binary is found, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir, 'llama-server' ) )
      || defined( $self->resolve_binary( $spec, $base_dir, 'llama-cli' ) ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Select a non-symlink GGUF quantization matching `$pattern` (excluding
#           `mmproj` files), or return `$fallback` if no pattern is given.
# Args    : $self     - AI::SaveTheModels::Engine::LlamaCpp instance.
#           $dir      - Model directory to search recursively.
#           $pattern  - Case-insensitive substring pattern (optional).
#           $fallback - Default GGUF path returned when `$pattern` is empty.
# Returns : Canonical path to the lexicographically first matching GGUF file,
#           or `$fallback`.
# Throws  : Dies if `$pattern` is supplied and no matching GGUF exists.
#-----------------------------------------------------------------------------
sub pick_quant ( $self, $dir, $pattern, $fallback ) {
    return $fallback unless defined $pattern && length $pattern;
    my @hits;
    if ( defined $dir && -d $dir ) {
        find(
            sub {
                # Reuse lstat result via `_` to skip symlinks and directories cheaply
                return unless !-l $_ && -f _ && /\.gguf\z/i && $_ !~ /mmproj/i;
                push @hits, File::Spec->canonpath($File::Find::name)
                  if $File::Find::name =~ /\Q$pattern\E/i;
            },
            $dir
        );
    }
    return ( sort @hits )[0] if @hits;
    die "ERROR: No GGUF matching '$pattern' found in '$dir'.\n";
}

#-----------------------------------------------------------------------------
# Purpose : Build the shell-free argv array for launching `llama-server` or
#           `llama-cli` with validated flags, bind settings, and optional mmproj.
# Args    : $self            - AI::SaveTheModels::Engine::LlamaCpp instance.
#           $spec            - Engine specification object.
#           $model_spec      - Model specification object.
#           $installed_entry - Installed catalog entry HashRef.
#           $base_dir        - Managed engine base directory.
#           %opts            - Optional `cli`, `quant`, `host`, `port`, `extra_args`.
# Returns : ArrayRef of command arguments.
# Throws  : Dies if binary or GGUF is missing, quant pattern fails to match,
#           flags have unbalanced quotes or forbidden bind flags in server mode,
#           or host/port validation fails.
#-----------------------------------------------------------------------------
sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    # Phase 1: Locate llama-cli or llama-server binary and target GGUF weight.
    my $bin_name = $opts{cli} ? 'llama-cli' : 'llama-server';
    my $exe      = $self->resolve_binary( $spec, $base_dir, $bin_name )
      or die "ERROR: '$bin_name' binary not found for engine '" . $spec->id . "'.\n";

    my $dir     = $installed_entry->{dir}     // '';
    my $default = $installed_entry->{default} // '';
    my $gguf    = $self->pick_quant( $dir, $opts{quant}, $default );
    die "ERROR: No GGUF weight file available for model '" . $model_spec->id . "'.\n"
      unless defined $gguf && length $gguf;

    # Phase 2: Parse flags safely, enforcing bind-flag rejection in server mode.
    my $is_cli = $opts{cli} ? 1 : 0;
    # Security invariant (SEC-13): Reject unbalanced quotes and block --host/--port in
    # catalog flags for server launches so loopback 127.0.0.1 bind defaults cannot be bypassed.
    my @flags = parse_model_flags( $installed_entry->{flags} // $model_spec->flags // '',
        forbid_bind_flags => !$is_cli, );
    my @cmd = ( $exe, '-m', $gguf, @flags );

    # Phase 3: Append validated host/port (server mode), mmproj, and extra args.
    if ( !$opts{cli} ) {
        my $host = validate_host( $opts{host} // $ENV{HOST} );
        my $port = validate_port( $opts{port} // $ENV{PORT} );
        push @cmd, ( '--host', $host, '--port', "$port" );
    }

    my $mmproj = $installed_entry->{mmproj} // '';
    push @cmd, ( '--mmproj', $mmproj ) if length $mmproj;
    push @cmd, @{ $opts{extra_args} // [] };

    return \@cmd;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Engine::LlamaCpp - llama.cpp inference engine driver

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Engine::LlamaCpp>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Engine::LlamaCpp;

    my $driver = AI::SaveTheModels::Engine::LlamaCpp->new;
    my $cmd    = $driver->build_launch_cmd(
        $engine_spec,
        $model_spec,
        $installed_entry,
        $engines_dir,
        quant => 'Q4_K_M',
        host  => '127.0.0.1',
        port  => 8080,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Engine::LlamaCpp> implements
L<AI::SaveTheModels::Role::Engine> for C<llama.cpp>. It resolves
C<llama-server> and C<llama-cli> across CMake, Alien, ReleaseBinary, and
SystemTool installations (with C<PATH> fallback), selects alternate GGUF
quantizations via C<quant> (ignoring symlinks and C<mmproj> files), binds
server mode to C<127.0.0.1:8080> by default with strict C<HOST>/C<PORT>
validation, and attaches C<--mmproj> for multimodal vision/OCR models.

Under C<SEC-13>, C<parse_model_flags> fails closed on unbalanced quotes and,
for server launches (when C<cli> is false), rejects C<--host>/C<--port> inside
catalog C<flags> so loopback bind defaults cannot be overridden by catalog
metadata.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $driver->driver_name >>

Returns C<'LlamaCpp'>.

=item C<< $driver->resolve_binary( $spec, $base_dir, $binary_name = 'llama-server' ) >>

Searches C<Builder::Alien> (if C<builder: alien>), C<find_tool> (if
C<builder: system_tool>), managed C<build>/engine directories, and finally
system C<PATH>. Returns the executable path or C<undef>.

=item C<< $driver->is_installed( $spec, $base_dir ) >>

Returns C<1> if either C<llama-server> or C<llama-cli> can be resolved, C<0>
otherwise.

=item C<< $driver->pick_quant( $dir, $pattern, $fallback ) >>

Recursively searches C<$dir> for regular, non-symlink C<.gguf> files (excluding
C<mmproj>) matching C<$pattern> case-insensitively and returns the
lexicographically first match. Returns C<$fallback> when C<$pattern> is empty.

=item C<< $driver->build_launch_cmd( $spec, $model_spec, $installed_entry, $base_dir, %opts ) >>

Constructs the argv arrayref for C<llama-server> (default) or C<llama-cli>
(C<< cli => 1 >>), appending C<--host>/C<--port> in server mode, C<--mmproj>
when configured, and any C<extra_args>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: 'llama-server'/'llama-cli' binary not found for engine 'E<lt>idE<gt>'.>

Thrown when C<resolve_binary> cannot locate the requested executable.

=item C<ERROR: No GGUF matching 'E<lt>patternE<gt>' found in 'E<lt>dirE<gt>'.>

Thrown by C<pick_quant> when no non-symlink GGUF matches C<$pattern>.

=item C<ERROR: No GGUF weight file available for model 'E<lt>idE<gt>'.>

Thrown when the resolved GGUF path is empty or undefined.

=item C<ERROR: Unbalanced quotes in model flags: '...'>

Thrown when model C<flags> contain unclosed single or double quotes (C<SEC-13>).

=item C<ERROR: Refusing network bind flag 'E<lt>tokE<gt>' in model flags; use --host/--port or HOST/PORT instead.>

Thrown in server mode when catalog C<flags> contain C<--host> or C<--port>
(C<SEC-13>).

=back

=head1 CONFIGURATION AND ENVIRONMENT

In server mode, reads C<$ENV{HOST}> and C<$ENV{PORT}> as defaults when
C<host>/C<port> options are omitted. Both are validated via
L<AI::SaveTheModels::Security/validate_host> and
L<AI::SaveTheModels::Security/validate_port>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Find>, L<File::Spec>.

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

C<pick_quant> selects the first match in ASCII lexicographical order when
multiple GGUF shards or variants match the same substring.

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

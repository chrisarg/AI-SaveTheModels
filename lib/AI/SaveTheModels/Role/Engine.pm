package AI::SaveTheModels::Role::Engine;
# ABSTRACT: Role defining the pluggable inference engine interface

use v5.36;

# VERSION

use Moo::Role;
use AI::SaveTheModels::Platform qw(is_win);
use AI::SaveTheModels::Security qw(assert_safe_cmd_args);

=for architecture
Every inference engine driver consumes this Moo::Role to separate engine
discovery and argv construction (`resolve_binary`, `is_installed`,
`build_launch_cmd`) from process invocation (`launch`). All drivers produce
plain argument arrays rather than shell command strings; `launch` validates
every element via `assert_safe_cmd_args` and invokes the executable directly
via indirect-object `exec { $exe }` on POSIX (replacing the Perl process so
signals propagate directly to the inference server) or foreground
`system { $exe }` on Windows (where Perl's `exec` does not preserve true
process-replacement semantics).

=cut

# Interface contract implemented by all inference engine drivers:
# - driver_name($self)                  : Return canonical driver name string
# - is_installed($self, $spec, $base)   : Return truthy if runnable binary exists
# - resolve_binary($self, $spec, $base) : Return absolute executable path or undef
# - build_launch_cmd($self, ...)        : Return argv ArrayRef or info HashRef
requires 'driver_name';
requires 'is_installed';
requires 'resolve_binary';
requires 'build_launch_cmd';

#-----------------------------------------------------------------------------
# Purpose : Execute a pre-validated argv array without invoking a system shell,
#           supporting dry-run inspection and POSIX exec vs Windows system.
# Args    : $self - Consumer instance implementing AI::SaveTheModels::Role::Engine.
#           $cmd  - Non-empty ArrayRef of executable path and command arguments.
#           %opts - Optional named arguments:
#                   dry_run => Bool (if true, return command metadata without running)
# Returns : HashRef `{ dry_run => 1, command => $cmd }` in dry-run mode, or
#           `{ exit_code => $code }` on Windows. Does not return on POSIX exec.
# Throws  : Dies on empty/non-arrayref command, unsafe command arguments,
#           Windows spawn failure, or POSIX exec failure.
#-----------------------------------------------------------------------------
sub launch ( $self, $cmd, %opts ) {
    # Phase 1: Validate command container and reject unsafe argument bytes.
    die "ERROR: Empty launch command.\n"
      unless ref($cmd) eq 'ARRAY' && @$cmd;
    assert_safe_cmd_args(@$cmd);

    my $exe = $cmd->[0];
    if ( $opts{dry_run} ) {
        return { dry_run => 1, command => $cmd };
    }

    # Phase 2: Invoke executable directly without shell interpretation.
    if ( is_win() ) {
        # Indirect-object block guarantees argv[0] bypasses cmd.exe even for 1-element @$cmd
        my $rc = system( {$exe} @$cmd );
        die "ERROR: Engine launch failed: $!\n" if $rc < 0;
        return { exit_code => ( $rc >> 8 ) };    # Extract child exit status byte
    }

    exec( {$exe} @$cmd ) or die "ERROR: exec failed for '$exe': $!\n";
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Role::Engine - Interface role for inference engine drivers

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Role::Engine> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    package AI::SaveTheModels::Engine::Custom;
    use v5.36;
    use Moo;

    with 'AI::SaveTheModels::Role::Engine';

    sub driver_name      ($self) { return 'Custom'; }
    sub resolve_binary   ( $self, $spec, $base_dir, $binary_name = undef ) { ... }
    sub is_installed     ( $self, $spec, $base_dir ) { ... }
    sub build_launch_cmd ( $self, $spec, $model_spec, $entry, $base_dir, %opts ) { ... }

    # Provided by the role:
    # my $res = $driver->launch( $cmd_arrayref, dry_run => 1 );

=head1 DESCRIPTION

C<AI::SaveTheModels::Role::Engine> defines the contract implemented by
C<LlamaCpp>, C<WhisperCpp>, C<StableDiffusionCpp>, C<Strata>, C<PythonVenv>,
and C<Generic> engine drivers under C<AI::SaveTheModels::Engine::*>.

In addition to requiring four driver methods, the role provides a shared
shell-free C<launch> method that validates arguments with
L<AI::SaveTheModels::Security/assert_safe_cmd_args> and executes binaries via
POSIX C<exec> or Windows foreground C<system>.

=head1 SUBROUTINES/METHODS

=head2 Required Methods

=over 4

=item C<< $engine->driver_name >>

Returns the driver identifier string (for example, C<'LlamaCpp'> or
C<'Generic'>).

=item C<< $engine->is_installed( $spec, $base_dir ) >>

Returns a boolean indicating whether a usable binary for C<$spec> is available
under C<$base_dir> (or via an Alien module / system C<PATH> where permitted).

=item C<< $engine->resolve_binary( $spec, $base_dir, $binary_name = undef ) >>

Resolves and returns the executable path for C<$spec>, or C<undef> if not
found.

=item C<< $engine->build_launch_cmd( $spec, $model_spec, $installed_entry, $base_dir, %opts ) >>

Builds and returns an arrayref of command arguments for launching the model,
or an informational hashref (for example, when L<AI::SaveTheModels::Engine::PythonVenv>
is invoked without a script argument).

=back

=head2 Provided Methods

=over 4

=item C<< $engine->launch( $cmd, %opts ) >>

Validates C<$cmd> (must be a non-empty arrayref passing
C<assert_safe_cmd_args>) and launches it without a shell.

When C<< dry_run => 1 >> is passed, returns
C<< { dry_run => 1, command => $cmd } >> without executing anything. On
Windows, runs C<< system( {$exe} @$cmd ) >> and returns
C<< { exit_code => ... } >>. On POSIX systems, replaces the current process
via C<< exec( {$exe} @$cmd ) >>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Empty launch command.>

Thrown by C<launch> when C<$cmd> is undefined, not an arrayref, or empty.

=item C<ERROR: Engine launch failed: E<lt>errnoE<gt>>

Thrown on Windows when C<system> fails to spawn the child process (return
value less than zero).

=item C<ERROR: exec failed for 'E<lt>exeE<gt>': E<lt>errnoE<gt>>

Thrown on POSIX when C<exec> fails to replace the current process.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This role reads no configuration files or environment variables directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo::Role>.

=item *

Distribution modules: L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

On Windows, C<launch> executes the engine synchronously via C<system> rather
than replacing the parent process via C<exec>, so callers receive an
C<exit_code> hashref instead of process replacement.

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

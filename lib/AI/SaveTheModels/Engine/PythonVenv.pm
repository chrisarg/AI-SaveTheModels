package AI::SaveTheModels::Engine::PythonVenv;
# ABSTRACT: Python virtual environment snapshot & script engine driver

use v5.36;

# VERSION

use Moo;

use AI::SaveTheModels::Builder::PythonVenv;
use AI::SaveTheModels::Platform qw(is_exe);
use AI::SaveTheModels::Security qw(parse_model_flags);

with 'AI::SaveTheModels::Role::Engine';

# Role::Engine canonical driver identifier accessor.
sub driver_name ($self) { return 'PythonVenv'; }

#-----------------------------------------------------------------------------
# Purpose : Resolve the Python interpreter executable inside the configured
#           virtual environment.
# Args    : $self        - AI::SaveTheModels::Engine::PythonVenv instance.
#           $spec        - Engine specification object.
#           $base_dir    - Managed engine base directory.
#           $binary_name - Unused (retained for Role::Engine compatibility).
# Returns : Path to executable venv Python interpreter, or undef if absent.
# Throws  : None.
#-----------------------------------------------------------------------------
sub resolve_binary ( $self, $spec, $base_dir, $binary_name = 'python' ) {
    my $builder = AI::SaveTheModels::Builder::PythonVenv->new;
    my $vpy     = $builder->venv_python( $spec, $base_dir );
    return is_exe($vpy) ? $vpy : undef;
}

#-----------------------------------------------------------------------------
# Purpose : Check whether the virtual environment's Python interpreter exists
#           and is executable.
# Args    : $self     - AI::SaveTheModels::Engine::PythonVenv instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if executable, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Build a Python invocation command when `extra_args` are provided,
#           or return informational snapshot metadata otherwise.
# Args    : $self            - AI::SaveTheModels::Engine::PythonVenv instance.
#           $spec            - Engine specification object.
#           $model_spec      - Model specification object.
#           $installed_entry - Installed catalog entry HashRef.
#           $base_dir        - Managed engine base directory.
#           %opts            - Optional `extra_args` ArrayRef (script and args).
# Returns : ArrayRef `[ $vpy, @flags, @extra ]` when `extra_args` is non-empty;
#           otherwise HashRef `{ info => 1, model_path => ..., python_env => ... }`.
# Throws  : Dies if `flags` contain unbalanced quotes (via `parse_model_flags`).
#-----------------------------------------------------------------------------
sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    my $vpy = $self->resolve_binary( $spec, $base_dir )
      // AI::SaveTheModels::Builder::PythonVenv->new->venv_python( $spec, $base_dir );
    my $model_dir = $installed_entry->{default} // $installed_entry->{dir} // '';
    my @extra     = @{ $opts{extra_args} // [] };

    if (@extra) {
        my @flags = parse_model_flags( $installed_entry->{flags} // $model_spec->flags // '' );
        return [ $vpy, @flags, @extra ];
    }

    # Informational display when no script is passed (matching v1 run_model.pl behavior)
    return {
        info       => 1,
        model_path => $model_dir,
        python_env => $vpy,
    };
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Engine::PythonVenv - Python snapshot and venv execution driver

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Engine::PythonVenv>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Engine::PythonVenv;

    my $driver = AI::SaveTheModels::Engine::PythonVenv->new;
    my $out    = $driver->build_launch_cmd(
        $engine_spec,
        $model_spec,
        $installed_entry,
        $engines_dir,
        extra_args => [ 'infer.py', '--prompt', 'hello' ],
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Engine::PythonVenv> implements
L<AI::SaveTheModels::Role::Engine> for Python snapshot models. It locates the
configured virtual environment interpreter via
L<AI::SaveTheModels::Builder::PythonVenv/venv_python> and either returns an
informational hashref (when no script arguments are passed, preserving v1
C<run_model.pl> behavior) or constructs an argv arrayref to run the supplied
Python script and arguments inside that environment.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $driver->driver_name >>

Returns C<'PythonVenv'>.

=item C<< $driver->resolve_binary( $spec, $base_dir, $binary_name = 'python' ) >>

Returns the executable venv Python path if present and executable, otherwise
C<undef>.

=item C<< $driver->is_installed( $spec, $base_dir ) >>

Returns C<1> if C<resolve_binary> returns a defined path, C<0> otherwise.

=item C<< $driver->build_launch_cmd( $spec, $model_spec, $installed_entry, $base_dir, %opts ) >>

When C<extra_args> is non-empty, parses model flags via
L<AI::SaveTheModels::Security/parse_model_flags> and returns
C<[ $vpy, @flags, @extra ]>. When C<extra_args> is empty, returns
C<< { info => 1, model_path => $model_dir, python_env => $vpy } >>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Unbalanced quotes in model flags: '...'>

Thrown by L<AI::SaveTheModels::Security/parse_model_flags> when model C<flags>
contain unclosed quotes and C<extra_args> is non-empty (C<SEC-13>).

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads no environment variables directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>.

=item *

Distribution modules: L<AI::SaveTheModels::Builder::PythonVenv>,
L<AI::SaveTheModels::Platform>, L<AI::SaveTheModels::Role::Engine>,
L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

When the venv has not been provisioned yet, C<build_launch_cmd> still returns
the expected path from C<Builder::PythonVenv::venv_python> rather than dying
early; subsequent execution surfaces the missing binary error.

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

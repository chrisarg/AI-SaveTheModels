package AI::SaveTheModels::Engine::PythonVenv;
# ABSTRACT: Python virtual environment snapshot & script engine driver

use v5.36;

# VERSION

use Moo;

use AI::SaveTheModels::Builder::PythonVenv;
use AI::SaveTheModels::Platform qw(is_exe);
use AI::SaveTheModels::Security qw(parse_model_flags);

with 'AI::SaveTheModels::Role::Engine';

sub driver_name ($self) { return 'PythonVenv'; }

sub resolve_binary ( $self, $spec, $base_dir, $binary_name = 'python' ) {
    my $builder = AI::SaveTheModels::Builder::PythonVenv->new;
    my $vpy     = $builder->venv_python( $spec, $base_dir );
    return is_exe($vpy) ? $vpy : undef;
}

sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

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

=head1 NAME

AI::SaveTheModels::Engine::PythonVenv - Python snapshot and venv execution driver

=head1 DESCRIPTION

Resolves the configured Python virtual environment executable and either
reports the local snapshot directory and Python interpreter path or executes a
user-supplied Python script against the environment.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

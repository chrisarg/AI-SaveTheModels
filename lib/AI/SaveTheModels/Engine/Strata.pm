package AI::SaveTheModels::Engine::Strata;
# ABSTRACT: Niko1221/Strata MoE inference engine driver

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform qw(find_tool);
use AI::SaveTheModels::Security qw(parse_model_flags validate_host validate_port);

with 'AI::SaveTheModels::Role::Engine';

sub driver_name ($self) { return 'Strata'; }

sub resolve_binary ( $self, $spec, $base_dir, $binary_name = undef ) {
    my @candidates = grep { defined && length } (
        $binary_name,
        $spec->binary,
        'strata-server',
        'strata',
        'strata-cli',
    );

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

sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    my $exe = $self->resolve_binary( $spec, $base_dir )
      or die "ERROR: Strata binary not found for engine '" . $spec->id . "'.\n";

    my $model_path = $installed_entry->{default} // $installed_entry->{dir} // '';
    die "ERROR: Missing Strata model path for '" . $model_spec->id . "'.\n"
      unless length $model_path;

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

    my @cmd = ( $exe, '--model', $model_path, @flags, '--host', $host, '--port', "$port" );
    push @cmd, @{ $opts{extra_args} // [] };

    return \@cmd;
}

=head1 NAME

AI::SaveTheModels::Engine::Strata - Niko1221/Strata sparse MoE inference engine driver

=head1 DESCRIPTION

Resolves C<strata-server> / C<strata> / C<strata-cli> binaries across CMake,
Cargo, ReleaseBinary, Alien, and SystemTool installs and launches pre-packed
C<.strata> MoE weights with safe loopback-by-default C<HOST>/C<PORT> binding.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

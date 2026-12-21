package AI::SaveTheModels::Engine::WhisperCpp;
# ABSTRACT: whisper.cpp inference engine driver (whisper-cli / whisper-server)

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform qw(find_tool);
use AI::SaveTheModels::Security qw(parse_model_flags validate_host validate_port);

with 'AI::SaveTheModels::Role::Engine';

sub driver_name ($self) { return 'WhisperCpp'; }

sub resolve_binary ( $self, $spec, $base_dir, $binary_name = 'whisper-cli' ) {
    my @candidates = defined($binary_name) && length($binary_name)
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

sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    my $want = $opts{server} ? 'whisper-server' : 'whisper-cli';
    my $exe  = $self->resolve_binary( $spec, $base_dir, $want )
      or die "ERROR: '$want' binary not found for engine '" . $spec->id . "'.\n";

    my $model_file = $installed_entry->{default} // '';
    die "ERROR: Missing Whisper GGML file for model '" . $model_spec->id . "'.\n"
      unless length $model_file;

    my $is_server = $opts{server} ? 1 : 0;
    # Security invariant (SEC-13): Reject unbalanced quotes and block --host/--port in
    # catalog flags when running whisper-server.
    my @flags = parse_model_flags(
        $installed_entry->{flags} // $model_spec->flags // '',
        forbid_bind_flags => $is_server,
    );
    my @cmd   = ( $exe, '-m', $model_file, @flags );

    if ( $opts{server} ) {
        my $host = validate_host( $opts{host} // $ENV{HOST} );
        my $port = validate_port( $opts{port} // $ENV{PORT} );
        push @cmd, ( '--host', $host, '--port', "$port" );
    }

    push @cmd, @{ $opts{extra_args} // [] };
    return \@cmd;
}

=head1 NAME

AI::SaveTheModels::Engine::WhisperCpp - whisper.cpp speech-to-text engine driver

=head1 DESCRIPTION

Resolves C<whisper-cli> and C<whisper-server> binaries and constructs safe
launch commands for GGML Whisper models (including loopback-only server mode).

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

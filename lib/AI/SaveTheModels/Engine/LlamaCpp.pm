package AI::SaveTheModels::Engine::LlamaCpp;
# ABSTRACT: llama.cpp inference engine driver (llama-server / llama-cli)

use v5.36;

# VERSION

use Moo;
use File::Find qw(find);
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform qw(find_tool);
use AI::SaveTheModels::Security qw(parse_model_flags validate_host validate_port);

with 'AI::SaveTheModels::Role::Engine';

sub driver_name ($self) { return 'LlamaCpp'; }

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

sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir, 'llama-server' ) )
      || defined( $self->resolve_binary( $spec, $base_dir, 'llama-cli' ) ) ? 1 : 0;
}

sub pick_quant ( $self, $dir, $pattern, $fallback ) {
    return $fallback unless defined $pattern && length $pattern;
    my @hits;
    if ( defined $dir && -d $dir ) {
        find(
            sub {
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

sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    my $bin_name = $opts{cli} ? 'llama-cli' : 'llama-server';
    my $exe      = $self->resolve_binary( $spec, $base_dir, $bin_name )
      or die "ERROR: '$bin_name' binary not found for engine '" . $spec->id . "'.\n";

    my $dir      = $installed_entry->{dir}     // '';
    my $default  = $installed_entry->{default} // '';
    my $gguf     = $self->pick_quant( $dir, $opts{quant}, $default );
    die "ERROR: No GGUF weight file available for model '" . $model_spec->id . "'.\n"
      unless defined $gguf && length $gguf;

    my $is_cli = $opts{cli} ? 1 : 0;
    # Security invariant (SEC-13): Reject unbalanced quotes and block --host/--port in
    # catalog flags for server launches so loopback 127.0.0.1 bind defaults cannot be bypassed.
    my @flags = parse_model_flags(
        $installed_entry->{flags} // $model_spec->flags // '',
        forbid_bind_flags => !$is_cli,
    );
    my @cmd   = ( $exe, '-m', $gguf, @flags );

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

=head1 NAME

AI::SaveTheModels::Engine::LlamaCpp - llama.cpp inference engine driver

=head1 DESCRIPTION

Resolves C<llama-server> and C<llama-cli> across CMake, Alien, ReleaseBinary,
and SystemTool installations, selects alternate quantizations via C<--quant>,
binds to C<127.0.0.1:8080> by default with strict C<HOST>/C<PORT> validation,
and attaches C<--mmproj> for vision/OCR models.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

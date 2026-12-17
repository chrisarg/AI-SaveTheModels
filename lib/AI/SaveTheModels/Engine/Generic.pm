package AI::SaveTheModels::Engine::Generic;
# ABSTRACT: Declarative YAML-only generic inference engine driver

use v5.36;

# VERSION

use Moo;
use File::Spec;
use Text::ParseWords qw(shellwords);

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform qw(find_tool);
use AI::SaveTheModels::Security qw(validate_host validate_port);

with 'AI::SaveTheModels::Role::Engine';

sub driver_name ($self) { return 'Generic'; }

sub resolve_binary ( $self, $spec, $base_dir, $binary_name = undef ) {
    my $target = $binary_name || $spec->binary || $spec->id;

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
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    my $exe = $self->resolve_binary( $spec, $base_dir )
      or die "ERROR: Binary not found for generic engine '" . $spec->id . "'.\n";

    my $model_path = $installed_entry->{default} // '';
    my $model_dir  = $installed_entry->{dir}     // $model_path;
    my $host       = validate_host( $opts{host} // $ENV{HOST} );
    my $port       = validate_port( $opts{port} // $ENV{PORT} );
    my @flags      = shellwords( $installed_entry->{flags} // $model_spec->flags // '' );
    my @extra      = @{ $opts{extra_args} // [] };

    my @tpl = @{ $spec->launch_template };
    if ( !@tpl ) {
        return [ $exe, $model_path, @flags, @extra ];
    }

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
        $val =~ s/\{binary\}/$exe/g;
        $val =~ s/\{model_path\}/$model_path/g;
        $val =~ s/\{model_dir\}/$model_dir/g;
        $val =~ s/\{host\}/$host/g;
        $val =~ s/\{port\}/$port/g;
        push @cmd, $val;
    }

    return \@cmd;
}

=head1 NAME

AI::SaveTheModels::Engine::Generic - Declarative YAML-only engine driver

=head1 DESCRIPTION

Allows users to wire arbitrary future inference binaries purely through
C<ai_config.yaml> via C<launch_template> token substitution
(C<{binary}>, C<{model_path}>, C<{model_dir}>, C<{host}>, C<{port}>,
C<{flags}>, C<{extra_args}>) without writing Perl code or invoking a shell.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

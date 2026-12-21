package AI::SaveTheModels::Engine::Generic;
# ABSTRACT: Declarative YAML-only generic inference engine driver

use v5.36;

# VERSION

use Moo;
use Cwd qw(realpath);
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform qw(find_tool is_win);
use AI::SaveTheModels::Security qw(
  assert_safe_cmd_args
  parse_model_flags
  sanitize_print
  validate_host
  validate_port
);

with 'AI::SaveTheModels::Role::Engine';

sub driver_name ($self) { return 'Generic'; }

sub _path_is_within_dir ( $path, $dir ) {
    return 0 unless defined($path) && defined($dir) && -d $dir;
    my $real_dir  = realpath($dir);
    my $real_path = realpath($path);
    return 0 unless defined($real_dir) && defined($real_path);
    if ( is_win() ) {
        for ( $real_dir, $real_path ) {
            s{\\}{/}g;
            s{\A//\?/unc/}{//}i;
            s{\A//\?/}{};
            s{([^:])/+\z}{$1};
            $_ = lc($_);
        }
    }
    else {
        s{(.)/+\z}{$1} for ( $real_dir, $real_path );
    }
    my $pfx = ( $real_dir =~ m{/\z} ) ? $real_dir : "$real_dir/";
    return ( $real_path eq $real_dir || index( $real_path, $pfx ) == 0 ) ? 1 : 0;
}

sub resolve_binary ( $self, $spec, $base_dir, $binary_name = undef, %opts ) {
    my $target = $binary_name || $spec->binary || $spec->id;

    # Security invariant (SEC-03): Reject path-qualified binaries in untrusted configs
    # unless --trust-config is explicitly enabled.
    return if !$opts{trust_config} && defined($target) && $target =~ m{[\\/:]};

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

    # Security invariant (SEC-03): Do not silently fall back to arbitrary PATH binaries
    # for non-system_tool Generic engines unless --trust-config is enabled.
    return find_tool($target) if $opts{trust_config};
    return;
}

sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    my $trust = $opts{trust_config} ? 1 : 0;

    # Security invariant (SEC-03): Require explicit --trust-config before executing
    # arbitrary system_tool or path-qualified binaries via declarative Generic configs.
    if ( $spec->builder eq 'system_tool' && !$trust ) {
        die "ERROR: Generic engine '" . sanitize_print( $spec->id )
          . "' uses 'system_tool' execution which requires --trust-config.\n";
    }
    if ( !$trust && defined( $spec->binary ) && $spec->binary =~ m{[\\/:]} ) {
        die "ERROR: Generic engine '" . sanitize_print( $spec->id )
          . "' specifies a path-qualified binary which requires --trust-config.\n";
    }

    my $exe = $self->resolve_binary( $spec, $base_dir, undef, trust_config => $trust )
      or die "ERROR: Binary not found for generic engine '" . $spec->id . "'.\n";

    if ( !$trust && $spec->builder ne 'alien' ) {
        my $eng_dir = File::Spec->catdir( $base_dir, $spec->id );
        if ( !_path_is_within_dir( $exe, $eng_dir ) ) {
            die "ERROR: Generic engine '" . sanitize_print( $spec->id )
              . "' binary resolves outside managed engine directory (pass --trust-config to allow).\n";
        }
    }

    my $model_path = $installed_entry->{default} // '';
    my $model_dir  = $installed_entry->{dir}     // $model_path;
    my $host       = validate_host( $opts{host} // $ENV{HOST} );
    my $port       = validate_port( $opts{port} // $ENV{PORT} );
    my @flags      = parse_model_flags( $installed_entry->{flags} // $model_spec->flags // '' );
    my @extra      = @{ $opts{extra_args} // [] };

    my @tpl = @{ $spec->launch_template };
    if ( !@tpl ) {
        my @cmd = ( $exe, $model_path, @flags, @extra );
        assert_safe_cmd_args(@cmd);
        return \@cmd;
    }

    # Security invariant (SEC-03): Perform single-pass placeholder expansion so literal
    # "{host}"/"{port}" substrings inside resolved paths are never double-substituted.
    my %vars = (
        binary     => $exe,
        model_path => $model_path,
        model_dir  => $model_dir,
        host       => $host,
        port       => "$port",
    );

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
        $val =~ s/\{(binary|model_path|model_dir|host|port)\}/$vars{$1}/g;
        push @cmd, $val;
    }

    assert_safe_cmd_args(@cmd);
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

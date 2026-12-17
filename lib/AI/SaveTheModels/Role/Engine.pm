package AI::SaveTheModels::Role::Engine;
# ABSTRACT: Role defining the pluggable inference engine interface

use v5.36;

# VERSION

use Moo::Role;
use AI::SaveTheModels::Platform qw(is_win);
use AI::SaveTheModels::Security qw(assert_safe_cmd_args);

requires 'driver_name';
requires 'is_installed';
requires 'resolve_binary';
requires 'build_launch_cmd';

sub launch ( $self, $cmd, %opts ) {
    die "ERROR: Empty launch command.\n"
      unless ref($cmd) eq 'ARRAY' && @$cmd;
    assert_safe_cmd_args(@$cmd);

    my $exe = $cmd->[0];
    if ( $opts{dry_run} ) {
        return { dry_run => 1, command => $cmd };
    }

    if ( is_win() ) {
        my $rc = system( {$exe} @$cmd );
        die "ERROR: Engine launch failed: $!\n" if $rc < 0;
        return { exit_code => ( $rc >> 8 ) };
    }

    exec( {$exe} @$cmd ) or die "ERROR: exec failed for '$exe': $!\n";
}

=head1 NAME

AI::SaveTheModels::Role::Engine - Interface role for inference engine drivers

=head1 DESCRIPTION

Defines the contract implemented by C<LlamaCpp>, C<WhisperCpp>,
C<StableDiffusionCpp>, C<Strata>, C<PythonVenv>, and C<Generic> engine drivers,
plus a shared shell-free L</launch> method using POSIX C<exec> or Windows
foreground C<system>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

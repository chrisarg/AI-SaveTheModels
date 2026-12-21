package AI::SaveTheModels::Builder::SystemTool;
# ABSTRACT: System PATH / explicit executable verification builder

use v5.36;

# VERSION

use Moo;

use AI::SaveTheModels::Platform qw(find_tool);

with 'AI::SaveTheModels::Role::Builder';

# Role::Builder canonical identifier accessor.
sub builder_name ($self) { return 'system_tool'; }

#-----------------------------------------------------------------------------
# Purpose : Check whether the configured system binary (or engine ID fallback)
#           can be located via Platform::find_tool.
# Args    : $self     - AI::SaveTheModels::Builder::SystemTool instance.
#           $spec     - Engine specification object providing `binary` and `id`.
#           $base_dir - Managed engine base directory (unused for system tools).
# Returns : Boolean (1 if executable is found, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_built ( $self, $spec, $base_dir ) {
    my $bin = $spec->binary || $spec->id;
    return defined( find_tool($bin) ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Verify that the preinstalled system binary exists and return its
#           resolved executable path.
# Args    : $self     - AI::SaveTheModels::Builder::SystemTool instance.
#           $spec     - Engine specification object providing `binary` and `id`.
#           $base_dir - Managed engine base directory (unused for system tools).
#           %opts     - Optional build options (unused by this builder).
# Returns : HashRef `{ ok => 1, skipped => 0, id => $id, binary => $path }`.
# Throws  : Dies if the binary cannot be found via Platform::find_tool.
#-----------------------------------------------------------------------------
sub install ( $self, $spec, $base_dir, %opts ) {
    my $bin  = $spec->binary || $spec->id;
    my $path = find_tool($bin)
      or die "ERROR: System tool '$bin' for engine '" . $spec->id . "' not found in PATH.\n";
    return { ok => 1, skipped => 0, id => $spec->id, binary => $path };
}

# No-op: preinstalled system executables are not archived by this builder.
sub archive ( $self, $spec, $base_dir, %opts ) {
    return;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Builder::SystemTool - System PATH binary verification builder

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Builder::SystemTool>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Builder::SystemTool;

    my $builder = AI::SaveTheModels::Builder::SystemTool->new;
    if ( !$builder->is_built( $engine_spec, $engines_dir ) ) {
        my $res = $builder->install( $engine_spec, $engines_dir );
        print "Resolved system binary: $res->{binary}\n";
    }

=head1 DESCRIPTION

C<AI::SaveTheModels::Builder::SystemTool> implements
L<AI::SaveTheModels::Role::Builder> for engines configured with
C<builder: system_tool>. It does not download or compile software; instead, it
verifies that a preinstalled binary is discoverable via
L<AI::SaveTheModels::Platform/find_tool>.

Note that L<AI::SaveTheModels::Platform/find_tool> delegates to
C<resolve_tool_with_source>, which ignores C<.> and relative C<PATH> entries
and rejects Windows C<.bat>/C<.cmd> shims (C<SEC-02>).

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $builder->builder_name >>

Returns C<'system_tool'>.

=item C<< $builder->is_built( $spec, $base_dir ) >>

Looks up C<< $spec->binary || $spec->id >> via C<find_tool> and returns C<1>
if found, C<0> otherwise. C<$base_dir> is ignored.

=item C<< $builder->install( $spec, $base_dir, %opts ) >>

Resolves C<< $spec->binary || $spec->id >> via C<find_tool> and returns
C<< { ok => 1, skipped => 0, id => $spec->id, binary => $path } >>, or dies
if not found.

=item C<< $builder->archive( $spec, $base_dir, %opts ) >>

No-op; returns C<undef> (empty list in list context).

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: System tool 'E<lt>binE<gt>' for engine 'E<lt>idE<gt>' not found in PATH.>

Thrown by C<install> when C<find_tool> cannot locate the configured system
executable.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Uses the system C<PATH> indirectly via
L<AI::SaveTheModels::Platform/find_tool>. Empty, C<.>, and relative C<PATH>
entries are ignored for safety.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>.

=item *

Distribution modules: L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Role::Builder>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

Does not check binary version compatibility or execute C<--version>; it only
confirms existence of a runnable executable path.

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

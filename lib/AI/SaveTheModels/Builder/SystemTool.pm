package AI::SaveTheModels::Builder::SystemTool;
# ABSTRACT: System PATH / explicit executable verification builder

use v5.36;

# VERSION

use Moo;

use AI::SaveTheModels::Platform qw(find_tool);

with 'AI::SaveTheModels::Role::Builder';

sub builder_name ($self) { return 'system_tool'; }

sub is_built ( $self, $spec, $base_dir ) {
    my $bin = $spec->binary || $spec->id;
    return defined( find_tool($bin) ) ? 1 : 0;
}

sub install ( $self, $spec, $base_dir, %opts ) {
    my $bin  = $spec->binary || $spec->id;
    my $path = find_tool($bin)
      or die "ERROR: System tool '$bin' for engine '" . $spec->id . "' not found in PATH.\n";
    return { ok => 1, skipped => 0, id => $spec->id, binary => $path };
}

sub archive ( $self, $spec, $base_dir, %opts ) {
    return;
}

=head1 NAME

AI::SaveTheModels::Builder::SystemTool - System PATH binary verification builder

=head1 DESCRIPTION

Verifies that a preinstalled system binary is available via
L<AI::SaveTheModels::Platform/find_tool> for engines using
C<builder: system_tool>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

package AI::SaveTheModels::Role::Builder;
# ABSTRACT: Role defining the pluggable engine/tool builder interface

use v5.36;

# VERSION

use Moo::Role;

requires 'builder_name';
requires 'is_built';
requires 'install';
requires 'archive';

=head1 NAME

AI::SaveTheModels::Role::Builder - Interface role for engine build and acquisition strategies

=head1 DESCRIPTION

Implemented by CMake, Cargo, Make, ReleaseBinary, PythonVenv, Alien, and
SystemTool builders under C<AI::SaveTheModels::Builder::*>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

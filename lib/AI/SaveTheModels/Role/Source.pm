package AI::SaveTheModels::Role::Source;
# ABSTRACT: Role defining the pluggable model source/registry interface

use v5.36;

# VERSION

use Moo::Role;

requires 'source_name';
requires 'resolve_files';
requires 'discover';
requires 'verify_hash';

=head1 NAME

AI::SaveTheModels::Role::Source - Interface role for pluggable model registries

=head1 DESCRIPTION

Implemented by L<AI::SaveTheModels::Source::HuggingFace>,
L<AI::SaveTheModels::Source::TheAIDB>, L<AI::SaveTheModels::Source::DirectURL>,
and L<AI::SaveTheModels::Source::Whisper>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

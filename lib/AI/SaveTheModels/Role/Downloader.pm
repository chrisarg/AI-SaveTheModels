package AI::SaveTheModels::Role::Downloader;
# ABSTRACT: Role defining the pluggable file download transport interface

use v5.36;

# VERSION

use Moo::Role;

requires 'name';
requires 'supports_resume';
requires 'check_available';
requires 'download_file';

=head1 NAME

AI::SaveTheModels::Role::Downloader - Interface role for weight download transports

=head1 DESCRIPTION

Implemented by L<AI::SaveTheModels::Downloader::Curl> (default resumable
multi-GB transport) and L<AI::SaveTheModels::Downloader::HTTPTiny> (pure-Perl
streaming fallback).

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

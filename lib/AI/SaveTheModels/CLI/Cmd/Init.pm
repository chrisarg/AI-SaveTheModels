package AI::SaveTheModels::CLI::Cmd::Init;
# ABSTRACT: Initialize ai_config.yaml from a bundled hardware profile

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Generate a v2 ai_config.yaml from a bundled hardware profile';

use AI::SaveTheModels::Config::Profiles;

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option profile => (
    is      => 'ro',
    format  => 's',
    default => sub {'cpu-only'},
    doc     => 'Hardware profile name (run --list-profiles to view all)',
);

option catalog => (
    is      => 'ro',
    format  => 's',
    default => sub {'default'},
    doc     => 'Bundled starter catalog name (default: default)',
);

option out => (
    is     => 'ro',
    format => 's',
    short  => 'o',
    doc    => 'Output YAML path (default: --config path)',
);

option list_profiles => (
    is  => 'ro',
    doc => 'List available bundled hardware profiles and exit',
);

option dry_run => (
    is  => 'ro',
    doc => 'Print generated YAML to STDOUT instead of writing to disk',
);

#-----------------------------------------------------------------------------
# Purpose : List bundled hardware profiles or write/preview a generated v2
#           ai_config.yaml from a selected profile and starter catalog.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Init instance.
# Returns : 0.
# Throws  : Propagates profile/catalog lookup or file-write errors from
#           AI::SaveTheModels::init_config.
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Short-circuit for --list-profiles without touching disk.
    if ( $self->list_profiles ) {
        my $list = AI::SaveTheModels::Config::Profiles->list_profiles;
        print "Available hardware profiles:\n";
        print "  - $_\n" for @$list;
        return 0;
    }

    # Phase 2: Render profile YAML and either print (--dry-run) or persist.
    my $app = $self->build_app;
    my $out = $self->out // $self->effective_config;
    my $res = $app->init_config(
        profile => $self->profile,
        catalog => $self->catalog,
        out     => $out,
        dry_run => $self->dry_run ? 1 : 0,
    );

    if ( $self->dry_run ) {
        print $res->{yaml};
    }
    else {
        print "==> Initialized '$res->{out}' from hardware profile '$res->{profile}'.\n";
    }
    return 0;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Init - stm init subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Init> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm init --list-profiles
    stm init --profile volta-12gb --out ai_config.yaml
    stm init --profile cpu-only --catalog default --dry-run

=head1 DESCRIPTION

Implements C<stm init> to list bundled hardware profiles and generate a
ready-to-use v2 C<ai_config.yaml>. Bundled share directory resolution walks at
most five parent directories from the resolved module path and refuses
symlinked C<share/> directories (never falling back to CWD).

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--profile NAME>

String. Hardware profile name (default: C<cpu-only>). Run C<--list-profiles>
to view all available profiles.

=item C<--catalog NAME>

String. Bundled starter catalog name (default: C<default>).

=item C<-o>, C<--out FILE>

String. Output YAML path (default: resolved C<--config> path).

=item C<--list-profiles>

Boolean flag (default: off). List available bundled hardware profiles and
exit.

=item C<--dry-run>

Boolean flag (default: off). Print generated YAML to C<STDOUT> instead of
writing to disk.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Lists available profiles when C<--list-profiles> is set, otherwise invokes
C<< $app->init_config >> and prints either the preview YAML or the initialized
output path. Returns C<0>.

=back

=head1 DIAGNOSTICS

Propagates unknown-profile, invalid-share-dir, or atomic write errors from
L<AI::SaveTheModels::Config::Profiles> and L<AI::SaveTheModels/init_config>.

=head1 CONFIGURATION AND ENVIRONMENT

Writes C<ai_config.yaml> (or the path given to C<--out>) unless C<--dry-run> is
specified.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>,
L<AI::SaveTheModels::Config::Profiles>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

None reported.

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

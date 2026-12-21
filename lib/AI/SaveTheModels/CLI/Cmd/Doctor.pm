package AI::SaveTheModels::CLI::Cmd::Doctor;
# ABSTRACT: Inspect Perl, CPAN extras, Alien::* providers, host tools, and GPU SDKs

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Diagnose Perl/CPAN stack, Alien::* providers, host tools, and GPU SDKs';
use JSON::MaybeXS ();

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option json => (
    is  => 'ro',
    doc => 'Emit diagnostics as JSON',
);

#-----------------------------------------------------------------------------
# Purpose : Collect and display Perl, CPAN extras, Alien::* providers, host
#           tools, GPU SDKs, and OS install hints as text or canonical JSON.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Doctor instance.
# Returns : 0.
# Throws  : Propagates unexpected errors from AI::SaveTheModels::doctor.
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Gather diagnostic snapshot and short-circuit for --json output.
    my $app  = $self->build_app;
    my $diag = $app->doctor;

    if ( $self->json ) {
        print JSON::MaybeXS->new( utf8 => 1, pretty => 1, canonical => 1 )->encode($diag);
        return 0;
    }

    # Phase 2: Render human-readable runtime and optional dependency summary.
    print "=== SaveTheModels Environment Doctor ===\n";
    printf "Perl:        %s\n", $diag->{perl_version};
    printf "OS:          %s (%s / %s)\n", $diag->{os}{pretty}, $diag->{os}{family},
      $diag->{os}{distro};
    printf "CPU Jobs:    %d\n",   $diag->{cpu_jobs};
    printf "Downloader:  %s\n\n", $diag->{downloader_mode};

    print "CPAN Recommended Extras:\n";
    for my $m ( sort keys %{ $diag->{cpan_recommended} } ) {
        printf "  %-22s %s\n", $m,
          $diag->{cpan_recommended}{$m} ? 'installed' : 'not installed (optional)';
    }

    print "\nOptional Alien::* Providers:\n";
    for my $m ( sort keys %{ $diag->{aliens} } ) {
        my $a = $diag->{aliens}{$m};
        printf "  %-22s %s\n", $m, $a->{installed} ? 'installed' : 'not installed (optional)';
    }

    # Phase 3: Display host CLI tool resolution, GPU SDK detection, and hints.
    print "\nHost Tools (explicit -> PATH -> Alien::*):\n";
    for my $t (qw(curl git cmake gmake make gcc g++ clang cargo python3 uv espeak-ng)) {
        my $info = $diag->{tools}{$t};
        if ( defined $info->{path} ) {
            my $src = $info->{alien_module} ? "alien:$info->{alien_module}" : $info->{source};
            printf "  %-12s %-10s %s\n", $t, "[$src]", $info->{path};
        }
        else {
            printf "  %-12s %s\n", $t, 'missing';
        }
    }

    print "\nGPU Toolkits:\n";
    for my $g (qw(cuda vulkan rocm metal)) {
        my $info = $diag->{gpu_sdks}{$g};
        my $det
          = $info->{available}
          ? join( ', ', sort keys %{ $info->{tools} } )
          : 'not detected';
        printf "  %-10s %s\n", uc($g), $det;
    }

    print "\nSuggested Install Commands ($diag->{os}{pretty}):\n";
    print "  Weights-only: $diag->{install_hints}{weights}\n";
    print "  Full stack:   $diag->{install_hints}{full}\n";
    return 0;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Doctor - stm doctor subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Doctor> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm doctor [--json]

=head1 DESCRIPTION

Implements C<stm doctor> to inspect Perl/CPAN extras, installed C<Alien::*>
providers, host build/archival tools (resolved via
C<< explicit -> PATH -> Alien::* >>, ignoring relative/CWD C<PATH> entries and
Windows C<.bat>/C<.cmd> shims), GPU toolkits (CUDA, Vulkan, ROCm, Metal), and
OS-specific install commands.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--json>

Boolean flag (default: off). Emit diagnostics as pretty-printed, canonical
UTF-8 JSON.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Calls C<< $app->doctor >>, prints either canonical JSON or the formatted
environment report to C<STDOUT>, and returns C<0>.

=back

=head1 DIAGNOSTICS

None directly. Dynamic provider probing restricts module names strictly to the
C<Alien::*> namespace.

=head1 CONFIGURATION AND ENVIRONMENT

Inspects C<PATH> (skipping C<.> and relative entries) and standard host tool
locations via L<AI::SaveTheModels::Platform>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>, L<JSON::MaybeXS>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>.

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

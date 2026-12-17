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

sub run ($self) {
    my $app  = $self->build_app;
    my $diag = $app->doctor;

    if ( $self->json ) {
        print JSON::MaybeXS->new( utf8 => 1, pretty => 1, canonical => 1 )->encode($diag);
        return 0;
    }

    print "=== SaveTheModels Environment Doctor ===\n";
    printf "Perl:        %s\n", $diag->{perl_version};
    printf "OS:          %s (%s / %s)\n", $diag->{os}{pretty}, $diag->{os}{family}, $diag->{os}{distro};
    printf "CPU Jobs:    %d\n", $diag->{cpu_jobs};
    printf "Downloader:  %s\n\n", $diag->{downloader_mode};

    print "CPAN Recommended Extras:\n";
    for my $m ( sort keys %{ $diag->{cpan_recommended} } ) {
        printf "  %-22s %s\n", $m, $diag->{cpan_recommended}{$m} ? 'installed' : 'not installed (optional)';
    }

    print "\nOptional Alien::* Providers:\n";
    for my $m ( sort keys %{ $diag->{aliens} } ) {
        my $a = $diag->{aliens}{$m};
        printf "  %-22s %s\n", $m, $a->{installed} ? 'installed' : 'not installed (optional)';
    }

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
        my $det  = $info->{available}
          ? join( ', ', sort keys %{ $info->{tools} } )
          : 'not detected';
        printf "  %-10s %s\n", uc($g), $det;
    }

    print "\nSuggested Install Commands ($diag->{os}{pretty}):\n";
    print "  Weights-only: $diag->{install_hints}{weights}\n";
    print "  Full stack:   $diag->{install_hints}{full}\n";
    return 0;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Doctor - stm doctor subcommand

=head1 DESCRIPTION

Implements C<stm doctor> to inspect Perl/CPAN extras, installed C<Alien::*>
providers, host build/archival tools, GPU toolkits, and OS-specific install
commands.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

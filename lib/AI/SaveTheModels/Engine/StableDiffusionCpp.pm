package AI::SaveTheModels::Engine::StableDiffusionCpp;
# ABSTRACT: stable-diffusion.cpp inference engine driver (sd-cli for FLUX.1 & SDXL)

use v5.36;

# VERSION

use Moo;
use File::Find qw(find);
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform qw(find_tool);
use AI::SaveTheModels::Security qw(parse_model_flags);

with 'AI::SaveTheModels::Role::Engine';

sub driver_name ($self) { return 'StableDiffusionCpp'; }

sub resolve_binary ( $self, $spec, $base_dir, $binary_name = 'sd-cli' ) {
    my @candidates = defined($binary_name) && length($binary_name)
      ? ( $binary_name, 'sd-cli', 'sd' )
      : ( $spec->binary // (), 'sd-cli', 'sd' );

    if ( $spec->builder eq 'alien' ) {
        my $alien = AI::SaveTheModels::Builder::Alien->new;
        for my $t (@candidates) {
            my $p = $alien->resolve_alien_binary( $spec, $t );
            return $p if defined $p;
        }
    }

    my $eng_dir = File::Spec->catdir( $base_dir, $spec->id );
    for my $t (@candidates) {
        if ( $spec->builder eq 'system_tool' ) {
            my $p = find_tool($t);
            return $p if defined $p;
        }
        for my $dir ( File::Spec->catdir( $eng_dir, 'build' ), $eng_dir ) {
            my $p = resolve_build_binary( $dir, $t );
            return $p if defined $p;
        }
    }

    for my $t (@candidates) {
        my $p = find_tool($t);
        return $p if defined $p;
    }
    return;
}

sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

sub _pick_quant ( $dir, $pattern, $fallback ) {
    return $fallback unless defined $pattern && length $pattern;
    my @hits;
    if ( defined $dir && -d $dir ) {
        find(
            sub {
                return unless !-l $_ && -f _ && /\.gguf\z/i && $_ !~ /mmproj/i;
                push @hits, File::Spec->canonpath($File::Find::name)
                  if $File::Find::name =~ /\Q$pattern\E/i;
            },
            $dir
        );
    }
    return ( sort @hits )[0] if @hits;
    die "ERROR: No GGUF matching '$pattern' found in '$dir'.\n";
}

sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    my $exe = $self->resolve_binary( $spec, $base_dir, 'sd-cli' )
      or die "ERROR: 'sd-cli' binary not found for engine '" . $spec->id . "'.\n";

    my @extra   = @{ $opts{extra_args} // [] };
    my $prompt  = $opts{prompt};
    $prompt = shift @extra if !defined($prompt) && @extra;
    die "ERROR: Image model '" . $model_spec->id . "' requires a text prompt.\n"
      unless defined $prompt && length $prompt;

    my $out = $opts{output};
    if ( !defined $out ) {
        if ( @extra && defined $extra[0] && length $extra[0] && $extra[0] !~ /\A-/ ) {
            $out = shift @extra;
        }
        else {
            $out = $model_spec->id . '_out.png';
        }
    }

    my @model_args;
    if ( $model_spec->kind eq 'sd_flux' ) {
        my $unet = _pick_quant(
            $installed_entry->{dir} // '',
            $opts{quant},
            $installed_entry->{default} // ''
        );
        @model_args = ( '--diffusion-model', $unet );
        push @model_args, ( '--vae',    $installed_entry->{vae} )    if $installed_entry->{vae};
        push @model_args, ( '--clip_l', $installed_entry->{clip_l} ) if $installed_entry->{clip_l};
        push @model_args, ( '--t5xxl',  $installed_entry->{t5xxl} )  if $installed_entry->{t5xxl};
    }
    else {
        @model_args = ( '-m', $installed_entry->{default} // '' );
    }

    my @flags = parse_model_flags( $installed_entry->{flags} // $model_spec->flags // '' );
    return [ $exe, @model_args, @flags, '-p', $prompt, '-o', $out, @extra ];
}

=head1 NAME

AI::SaveTheModels::Engine::StableDiffusionCpp - stable-diffusion.cpp image generation driver

=head1 DESCRIPTION

Drives C<sd-cli> for both multi-component C<sd_flux> (FLUX.1 GGUF + VAE/CLIP-L/T5-XXL)
and single-file C<sd_single> (SDXL) models, preserving the safe output-path
heuristic for trailing C<--steps>/C<--seed> flags.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

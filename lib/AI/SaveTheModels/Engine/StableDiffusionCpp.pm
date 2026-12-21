package AI::SaveTheModels::Engine::StableDiffusionCpp;
# ABSTRACT: stable-diffusion.cpp inference engine driver (sd-cli for FLUX.1 & SDXL)

use v5.36;

# VERSION

use Moo;
use File::Find qw(find);
use File::Spec;

use AI::SaveTheModels::Builder::Alien;
use AI::SaveTheModels::Builder::Command qw(resolve_build_binary);
use AI::SaveTheModels::Platform         qw(find_tool);
use AI::SaveTheModels::Security         qw(parse_model_flags);

with 'AI::SaveTheModels::Role::Engine';

# Role::Engine canonical driver identifier accessor.
sub driver_name ($self) { return 'StableDiffusionCpp'; }

#-----------------------------------------------------------------------------
# Purpose : Resolve `sd-cli` (or fallback `sd`) across Alien, SystemTool,
#           managed build directories, and system PATH.
# Args    : $self        - AI::SaveTheModels::Engine::StableDiffusionCpp instance.
#           $spec        - Engine specification object.
#           $base_dir    - Managed engine base directory.
#           $binary_name - Optional preferred executable name (default `'sd-cli'`).
# Returns : Executable path string, or undef if not found.
# Throws  : None.
#-----------------------------------------------------------------------------
sub resolve_binary ( $self, $spec, $base_dir, $binary_name = 'sd-cli' ) {
    my @candidates
      = defined($binary_name) && length($binary_name)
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

#-----------------------------------------------------------------------------
# Purpose : Check whether `sd-cli` / `sd` can be resolved for this engine.
# Args    : $self     - AI::SaveTheModels::Engine::StableDiffusionCpp instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if found, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_installed ( $self, $spec, $base_dir ) {
    return defined( $self->resolve_binary( $spec, $base_dir ) ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Select a non-symlink GGUF quantization matching `$pattern` (excluding
#           `mmproj` files), or return `$fallback` if no pattern is given.
# Args    : $dir      - Model directory to search recursively.
#           $pattern  - Case-insensitive substring pattern (optional).
#           $fallback - Default GGUF path returned when `$pattern` is empty.
# Returns : Canonical path to the lexicographically first matching GGUF file,
#           or `$fallback`.
# Throws  : Dies if `$pattern` is supplied and no matching GGUF exists.
#-----------------------------------------------------------------------------
sub _pick_quant ( $dir, $pattern, $fallback ) {
    return $fallback unless defined $pattern && length $pattern;
    my @hits;
    if ( defined $dir && -d $dir ) {
        find(
            sub {
                # Reuse lstat result via `_` to skip symlinks and directories cheaply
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

#-----------------------------------------------------------------------------
# Purpose : Build the shell-free argv array for launching `sd-cli` on either
#           multi-component `sd_flux` (FLUX.1) or single-file `sd_single` (SDXL)
#           models.
# Args    : $self            - AI::SaveTheModels::Engine::StableDiffusionCpp instance.
#           $spec            - Engine specification object.
#           $model_spec      - Model specification object (`id`, `kind`, `flags`).
#           $installed_entry - Installed catalog entry HashRef.
#           $base_dir        - Managed engine base directory.
#           %opts            - Optional `prompt`, `output`, `quant`, `extra_args`.
# Returns : ArrayRef of command arguments.
# Throws  : Dies if `sd-cli` is missing, prompt is missing, `quant` matches no
#           GGUF, or model flags contain unbalanced quotes.
#-----------------------------------------------------------------------------
sub build_launch_cmd ( $self, $spec, $model_spec, $installed_entry, $base_dir, %opts ) {
    # Phase 1: Locate sd-cli binary and extract prompt/output arguments.
    my $exe = $self->resolve_binary( $spec, $base_dir, 'sd-cli' )
      or die "ERROR: 'sd-cli' binary not found for engine '" . $spec->id . "'.\n";

    my @extra  = @{ $opts{extra_args} // [] };
    my $prompt = $opts{prompt};
    $prompt = shift @extra if !defined($prompt) && @extra;
    die "ERROR: Image model '" . $model_spec->id . "' requires a text prompt.\n"
      unless defined $prompt && length $prompt;

    # DEFENSIVE: Treat the first trailing token as an output path only if it does
    # not start with `-`, so flags like `--steps 20` or `--seed 42` are never
    # mistakenly consumed as the output image filename.
    my $out = $opts{output};
    if ( !defined $out ) {
        if ( @extra && defined $extra[0] && length $extra[0] && $extra[0] !~ /\A-/ ) {
            $out = shift @extra;
        }
        else {
            $out = $model_spec->id . '_out.png';
        }
    }

    # Phase 2: Assemble FLUX multi-component args or single-checkpoint args.
    my @model_args;
    if ( $model_spec->kind eq 'sd_flux' ) {
        my $unet = _pick_quant( $installed_entry->{dir} // '',
            $opts{quant}, $installed_entry->{default} // '' );
        @model_args = ( '--diffusion-model', $unet );
        push @model_args, ( '--vae',    $installed_entry->{vae} )    if $installed_entry->{vae};
        push @model_args, ( '--clip_l', $installed_entry->{clip_l} ) if $installed_entry->{clip_l};
        push @model_args, ( '--t5xxl',  $installed_entry->{t5xxl} )  if $installed_entry->{t5xxl};
    }
    else {
        @model_args = ( '-m', $installed_entry->{default} // '' );
    }

    # Phase 3: Parse model flags safely and return complete argv arrayref.
    my @flags = parse_model_flags( $installed_entry->{flags} // $model_spec->flags // '' );
    return [ $exe, @model_args, @flags, '-p', $prompt, '-o', $out, @extra ];
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Engine::StableDiffusionCpp - stable-diffusion.cpp image generation driver

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Engine::StableDiffusionCpp>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Engine::StableDiffusionCpp;

    my $driver = AI::SaveTheModels::Engine::StableDiffusionCpp->new;
    my $cmd    = $driver->build_launch_cmd(
        $engine_spec,
        $model_spec,
        $installed_entry,
        $engines_dir,
        prompt     => 'a calm harbor at dawn',
        output     => 'harbor.png',
        extra_args => [ '--steps', '20' ],
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Engine::StableDiffusionCpp> implements
L<AI::SaveTheModels::Role::Engine> for C<stable-diffusion.cpp> (C<sd-cli> /
C<sd>). It supports both multi-component C<sd_flux> models (FLUX.1 GGUF
diffusion weights plus optional C<--vae>, C<--clip_l>, and C<--t5xxl>
components) and single-file C<sd_single> models (such as SDXL).

When C<output> is omitted, the first positional argument in C<extra_args> is
consumed as the output filename only if it does not begin with C<->, ensuring
trailing options such as C<--steps> or C<--seed> are never misread as file
paths.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $driver->driver_name >>

Returns C<'StableDiffusionCpp'>.

=item C<< $driver->resolve_binary( $spec, $base_dir, $binary_name = 'sd-cli' ) >>

Searches C<Builder::Alien> (if C<builder: alien>), C<find_tool> (if
C<builder: system_tool>), managed C<build>/engine directories, and finally
system C<PATH> for C<$binary_name>, C<sd-cli>, and C<sd>. Returns the
executable path or C<undef>.

=item C<< $driver->is_installed( $spec, $base_dir ) >>

Returns C<1> if C<resolve_binary> succeeds, C<0> otherwise.

=item C<< $driver->build_launch_cmd( $spec, $model_spec, $installed_entry, $base_dir, %opts ) >>

Constructs the argv arrayref for C<sd-cli>. Takes C<prompt> (falling back to
the first element of C<extra_args>), optional C<output> (falling back to the
next non-option element of C<extra_args> or C<E<lt>idE<gt>_out.png>), optional
C<quant> (for C<sd_flux>), and C<extra_args>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: 'sd-cli' binary not found for engine 'E<lt>idE<gt>'.>

Thrown when C<resolve_binary> cannot locate C<sd-cli> or C<sd>.

=item C<ERROR: Image model 'E<lt>idE<gt>' requires a text prompt.>

Thrown when neither C<prompt> nor a positional element in C<extra_args> is
supplied.

=item C<ERROR: No GGUF matching 'E<lt>patternE<gt>' found in 'E<lt>dirE<gt>'.>

Thrown when C<quant> is supplied for an C<sd_flux> model and no non-symlink
GGUF matches.

=item C<ERROR: Unbalanced quotes in model flags: '...'>

Thrown by L<AI::SaveTheModels::Security/parse_model_flags> when model C<flags>
contain unclosed quotes (C<SEC-13>).

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads no environment variables directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Find>, L<File::Spec>.

=item *

CPAN modules: L<Moo>.

=item *

Distribution modules: L<AI::SaveTheModels::Builder::Alien>,
L<AI::SaveTheModels::Builder::Command>, L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Role::Engine>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

Quantization selection via C<quant> applies only to C<sd_flux> models, not
C<sd_single>.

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

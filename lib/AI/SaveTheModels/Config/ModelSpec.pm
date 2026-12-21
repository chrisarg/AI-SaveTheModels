package AI::SaveTheModels::Config::ModelSpec;
# ABSTRACT: Immutable model catalog specification value object

use v5.36;

# VERSION

use Moo;
use Types::Standard          qw(ArrayRef HashRef Maybe Str);
use AI::SaveTheModels::Types qw(
  HttpsUrl
  ModelKind
  OptionalSha256Hex
  RepoSlug
  SafeFilename
  SafeId
  SourceKind
);

=for architecture
ModelSpec normalizes v1 and v2 YAML model entries into a single immutable value
object spanning `huggingface`, `theaidb`, `whisper`, and `direct_url` sources. Companion
asset URL/SHA-256 pairs (`vae_*`, `clip_l_*`, `t5xxl_*`) support multi-file
Flux pipelines alongside generic `files` arrays. When `engine` is omitted,
`effective_engine` maps each `kind` (and the `strata` tier for `hf_snapshot`)
to its canonical default engine identifier.

=cut

# Core model identity, catalog tier, source backend, and engine binding.
has id => (
    is       => 'ro',
    isa      => SafeId,
    required => 1,
);

has tier => (
    is      => 'ro',
    isa     => Str,
    default => sub {'default'},
);

has kind => (
    is       => 'ro',
    isa      => ModelKind,
    required => 1,
);

has source => (
    is      => 'ro',
    isa     => SourceKind,
    default => sub {'huggingface'},
);

has engine => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

# Single-file or repository download coordinates and integrity pin.
has repo => (
    is      => 'ro',
    isa     => Maybe [RepoSlug],
    default => sub {undef},
);

has rev => (
    is      => 'ro',
    isa     => Str,
    default => sub {'main'},
);

has model => (
    is      => 'ro',
    isa     => Maybe [SafeId],
    default => sub {undef},
);

has model_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub {undef},
);

has filename => (
    is      => 'ro',
    isa     => Maybe [SafeFilename],
    default => sub {undef},
);

has sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub {''},
);

# Quantization filtering, multimodal projector, and launch-flag metadata.
has quant_regex => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

has exclude_regex => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

has default_quant => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

has mmproj => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

has flags => (
    is      => 'ro',
    isa     => Str,
    default => sub {''},
);

# Companion asset URLs and optional SHA-256 pins (Flux / multi-file models).
has vae_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub {undef},
);

has vae_sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub {''},
);

has clip_l_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub {undef},
);

has clip_l_sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub {''},
);

has t5xxl_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub {undef},
);

has t5xxl_sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub {''},
);

has files => (
    is      => 'ro',
    isa     => ArrayRef [HashRef],
    default => sub { [] },
);

has license => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

# Return the primary human-readable source identifier for display purposes.
sub source_display ($self) {
    return $self->repo // $self->model_url // $self->model // '';
}

#-----------------------------------------------------------------------------
# Purpose : Resolve the inference engine identifier responsible for running
#           this model, falling back to a kind/tier default when `engine` is
#           unset.
# Args    : $self - AI::SaveTheModels::Config::ModelSpec instance.
# Returns : Str engine identifier (explicit `engine`, or default derived from
#           `kind` and `tier`).
# Throws  : None.
#-----------------------------------------------------------------------------
sub effective_engine ($self) {
    return $self->engine if defined $self->engine && length $self->engine;
    my $kind = $self->kind;
    return 'llama.cpp'            if $kind eq 'hf_gguf';
    return 'stable-diffusion.cpp' if $kind eq 'sd_flux' || $kind eq 'sd_single';
    return 'whisper.cpp'          if $kind eq 'whisper';
    return 'strata'               if $kind eq 'hf_snapshot' && $self->tier eq 'strata';
    return 'python-default'       if $kind eq 'hf_snapshot';
    return 'generic';
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Config::ModelSpec - Immutable model catalog specification value object

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Config::ModelSpec>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Config::ModelSpec;

    my $model = AI::SaveTheModels::Config::ModelSpec->new(
        id            => 'qwen-small',
        tier          => 'small',
        kind          => 'hf_gguf',
        source        => 'huggingface',
        repo          => 'Qwen/Qwen2.5-0.5B-Instruct-GGUF',
        default_quant => 'q4_k_m',
    );

    say $model->source_display;      # Qwen/Qwen2.5-0.5B-Instruct-GGUF
    say $model->effective_engine;    # llama.cpp

=head1 DESCRIPTION

C<AI::SaveTheModels::Config::ModelSpec> is an immutable L<Moo> value object
representing a single model entry loaded from C<ai_config.yaml>. It supports
both v1 and v2 schema attributes covering Hugging Face repositories, TheAIDB
exports, Whisper models, Flux multi-asset diffusion pipelines, generic models,
and direct HTTPS downloads.

=head1 ATTRIBUTES

All attributes are read-only (C<< is => 'ro' >>).

=over 4

=item C<id>

Required L<AI::SaveTheModels::Types/SafeId>. Unique catalog identifier for the
model.

=item C<tier>

C<Str>, default C<'default'>. Logical grouping tag used by tier selectors
(for example C<small>, C<large>, or C<strata>).

=item C<kind>

Required L<AI::SaveTheModels::Types/ModelKind>. Determines download resolution
and default engine dispatch (C<hf_gguf>, C<hf_snapshot>, C<sd_flux>,
C<sd_single>, C<whisper>, C<direct_url>, C<generic>).

=item C<source>

L<AI::SaveTheModels::Types/SourceKind>, default C<'huggingface'>. Source
plugin key used to resolve downloadable files.

=item C<engine>

C<Maybe[Str]>, default C<undef>. Explicit engine ID overriding the default
returned by C<effective_engine>.

=item C<repo>

C<Maybe[RepoSlug]>, default C<undef>. Repository slug (C<owner/name>) for
Hugging Face sources.

=item C<rev>

C<Str>, default C<'main'>. Repository revision, branch, tag, or commit hash.

=item C<model>

C<Maybe[SafeId]>, default C<undef>. Logical model name (used by sources such
as Whisper or TheAIDB).

=item C<model_url>

C<Maybe[HttpsUrl]>, default C<undef>. Direct HTTPS download URL for single-file
entries.

=item C<filename>

C<Maybe[SafeFilename]>, default C<undef>. Target filename override for
single-file downloads.

=item C<sha256>

L<AI::SaveTheModels::Types/OptionalSha256Hex>, default C<''>. Optional pinned
64-hex SHA-256 digest for the primary model file.

=item C<quant_regex>

C<Maybe[Str]>, default C<undef>. Optional per-model regex selecting candidate
quantization files.

=item C<exclude_regex>

C<Maybe[Str]>, default C<undef>. Optional per-model regex excluding matching
candidate files.

=item C<default_quant>

C<Maybe[Str]>, default C<undef>. Preferred quantization pattern for launch and
download selection.

=item C<mmproj>

C<Maybe[Str]>, default C<undef>. Optional multimodal projector filename or
pattern for vision-language GGUF models.

=item C<flags>

C<Str>, default C<''>. Extra CLI flag string passed to the inference engine
at launch time (parsed and validated by
L<AI::SaveTheModels::Security/parse_model_flags>).

=item C<vae_url> / C<vae_sha256>

C<Maybe[HttpsUrl]> (default C<undef>) and
L<AI::SaveTheModels::Types/OptionalSha256Hex> (default C<''>) for companion
Flux VAE weights.

=item C<clip_l_url> / C<clip_l_sha256>

C<Maybe[HttpsUrl]> (default C<undef>) and
L<AI::SaveTheModels::Types/OptionalSha256Hex> (default C<''>) for companion
CLIP-L encoder weights.

=item C<t5xxl_url> / C<t5xxl_sha256>

C<Maybe[HttpsUrl]> (default C<undef>) and
L<AI::SaveTheModels::Types/OptionalSha256Hex> (default C<''>) for companion
T5-XXL encoder weights.

=item C<files>

C<ArrayRef[HashRef]>, default C<[]>. Explicit list of file descriptors for
multi-file entries.

=item C<license>

C<Maybe[Str]>, default C<undef>. Optional SPDX or free-form license label
recorded by catalog scanners.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< AI::SaveTheModels::Config::ModelSpec->new( %attrs ) >>

Inherited L<Moo> constructor. Validates attributes against
L<AI::SaveTheModels::Types> constraints.

=item C<< $model->source_display >>

Returns the first defined value among C<repo>, C<model_url>, and C<model>, or
an empty string if none are set.

=item C<< $model->effective_engine >>

Returns the explicit C<engine> attribute when set and non-empty. Otherwise
maps C<kind> (and C<tier>) to the canonical default engine identifier:

=over 4

=item * C<hf_gguf> =E<gt> C<'llama.cpp'>

=item * C<sd_flux>, C<sd_single> =E<gt> C<'stable-diffusion.cpp'>

=item * C<whisper> =E<gt> C<'whisper.cpp'>

=item * C<hf_snapshot> with C<tier eq 'strata'> =E<gt> C<'strata'>

=item * C<hf_snapshot> (other tiers) =E<gt> C<'python-default'>

=item * fallback =E<gt> C<'generic'>

=back

=back

=head1 DIAGNOSTICS

Type constraint violations thrown by L<Moo>/L<Type::Tiny> during C<new()>
indicate unsafe IDs, invalid filenames (including Windows reserved names or
NTFS ADS colons under SEC-07), non-HTTPS URLs, or malformed SHA-256 digests.

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no files or environment variables directly. Instances are
normally constructed by L<AI::SaveTheModels::Config::Loader>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Types>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

Nested reference attributes (C<files>) are shallowly immutable; callers must
avoid mutating the returned arrayref or its element hashrefs in place.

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

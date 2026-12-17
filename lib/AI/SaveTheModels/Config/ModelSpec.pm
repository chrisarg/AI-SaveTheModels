package AI::SaveTheModels::Config::ModelSpec;
# ABSTRACT: Immutable model catalog specification value object

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(ArrayRef HashRef Maybe Str);
use AI::SaveTheModels::Types qw(
  HttpsUrl
  ModelKind
  OptionalSha256Hex
  RepoSlug
  SafeFilename
  SafeId
  SourceKind
);

has id => (
    is       => 'ro',
    isa      => SafeId,
    required => 1,
);

has tier => (
    is      => 'ro',
    isa     => Str,
    default => sub { 'default' },
);

has kind => (
    is       => 'ro',
    isa      => ModelKind,
    required => 1,
);

has source => (
    is      => 'ro',
    isa     => SourceKind,
    default => sub { 'huggingface' },
);

has engine => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has repo => (
    is      => 'ro',
    isa     => Maybe [RepoSlug],
    default => sub { undef },
);

has rev => (
    is      => 'ro',
    isa     => Str,
    default => sub { 'main' },
);

has model => (
    is      => 'ro',
    isa     => Maybe [SafeId],
    default => sub { undef },
);

has model_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub { undef },
);

has filename => (
    is      => 'ro',
    isa     => Maybe [SafeFilename],
    default => sub { undef },
);

has sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub { '' },
);

has quant_regex => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has exclude_regex => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has default_quant => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has mmproj => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has flags => (
    is      => 'ro',
    isa     => Str,
    default => sub { '' },
);

has vae_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub { undef },
);

has vae_sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub { '' },
);

has clip_l_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub { undef },
);

has clip_l_sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub { '' },
);

has t5xxl_url => (
    is      => 'ro',
    isa     => Maybe [HttpsUrl],
    default => sub { undef },
);

has t5xxl_sha256 => (
    is      => 'ro',
    isa     => OptionalSha256Hex,
    default => sub { '' },
);

has files => (
    is      => 'ro',
    isa     => ArrayRef [HashRef],
    default => sub { [] },
);

has license => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

sub source_display ($self) {
    return $self->repo // $self->model_url // $self->model // '';
}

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

=head1 NAME

AI::SaveTheModels::Config::ModelSpec - Model catalog entry specification

=head1 DESCRIPTION

Immutable L<Moo> value object representing a single model entry in
C<ai_config.yaml> (supporting both v1 and v2 schema fields).

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

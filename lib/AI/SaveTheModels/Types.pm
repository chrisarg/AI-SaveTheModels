package AI::SaveTheModels::Types;
# ABSTRACT: Type::Tiny type library for AI::SaveTheModels

use v5.36;

# VERSION

use Type::Library -base, -declare => qw(
  SafeId
  SafeEngineId
  SafeFilename
  HttpsUrl
  Sha256Hex
  OptionalSha256Hex
  RepoSlug
  LicenseToken
  PortNumber
  SafeHost
  SafeCliToken
  ModelKind
  BuilderKind
  SourceKind
  PositiveInt
  NonNegInt
);
use Type::Utils -all;
use Types::Standard qw(Int Str);

declare PositiveInt,
  as Int,
  where { $_ >= 1 },
  message { 'Must be a positive integer (>= 1)' };

declare NonNegInt,
  as Int,
  where { $_ >= 0 },
  message { 'Must be a non-negative integer (>= 0)' };

declare SafeId,
  as Str,
  where {
    length($_) > 0
      && $_ =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/
      && $_ !~ /\A\.{1,2}\z/;
  },
  message {
    'Unsafe identifier (expected alphanumeric start, chars [A-Za-z0-9._-] only)';
  };

declare SafeEngineId,
  as SafeId,
  where {
    lc($_) ne 'models' && lc($_) ne 'archives';
  },
  message {
    'Unsafe or reserved engine/venv identifier (must be a SafeId and not reserved names "models" or "archives")';
  };

declare SafeFilename,
  as Str,
  where {
    length($_) > 0
      && $_ ne '.'
      && $_ ne '..'
      && $_ !~ m{[\\/\x00-\x1f\x7f]}
      && $_ !~ /\A[A-Za-z]:/;
  },
  message { 'Unsafe leaf filename (must not contain path separators, drives, or control bytes)' };

declare HttpsUrl,
  as Str,
  where { $_ =~ m{\Ahttps://[^\s\x00-\x1f\x7f]+\z}i },
  message { 'Must be a valid https:// URL with no whitespace or control characters' };

declare Sha256Hex,
  as Str,
  where { $_ =~ /\A[0-9a-fA-F]{64}\z/ },
  message { 'Must be a 64-character hexadecimal SHA256 digest' };

declare OptionalSha256Hex,
  as Str,
  where { $_ eq '' || $_ =~ /\A[0-9a-fA-F]{64}\z/ },
  message { 'Must be empty or a 64-character hexadecimal SHA256 digest' };

declare RepoSlug,
  as Str,
  where {
    if ( $_ =~ m{\A([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)\z} ) {
      my ( $org, $name ) = ( $1, $2 );
      return $org !~ /\A\.{1,2}\z/ && $name !~ /\A\.{1,2}\z/;
    }
    return 0;
  },
  message { 'Must be a valid two-segment org/name repository slug without dot traversal' };

declare LicenseToken,
  as Str,
  where { $_ =~ /\A[a-z0-9.+_-]+\z/ },
  message { 'Must be a lowercase SPDX-style license identifier ([a-z0-9.+_-]+)' };

declare PortNumber,
  as Int,
  where { $_ >= 1 && $_ <= 65535 },
  message { 'Port number must be an integer between 1 and 65535' };

declare SafeHost,
  as Str,
  where {
    length($_) > 0
      && $_ !~ /[\s\x00-\x1f\x7f]/
      && $_ !~ /\A-/;
  },
  message { 'Host must be non-empty, contain no whitespace/control bytes, and not begin with -' };

declare SafeCliToken,
  as Str,
  where {
    length($_) > 0
      && $_ !~ /[\x00\r\n]/
      && $_ !~ /\A-/;
  },
  message { 'CLI token must be non-empty, free of NUL/CR/LF, and not begin with -' };

declare ModelKind,
  as Str,
  where {
    $_ eq 'hf_gguf'
      || $_ eq 'hf_snapshot'
      || $_ eq 'sd_flux'
      || $_ eq 'sd_single'
      || $_ eq 'whisper'
      || $_ eq 'direct_url'
      || $_ eq 'generic';
  },
  message { 'Unsupported model kind' };

declare BuilderKind,
  as Str,
  where {
    $_ eq 'cmake'
      || $_ eq 'cargo'
      || $_ eq 'make'
      || $_ eq 'release_binary'
      || $_ eq 'python_venv'
      || $_ eq 'alien'
      || $_ eq 'system_tool'
      || $_ eq 'none';
  },
  message { 'Unsupported builder kind' };

declare SourceKind,
  as Str,
  where {
    $_ eq 'huggingface'
      || $_ eq 'theaidb'
      || $_ eq 'direct_url'
      || $_ eq 'whisper';
  },
  message { 'Unsupported source kind' };

=head1 NAME

AI::SaveTheModels::Types - Type::Tiny constraint library for AI::SaveTheModels

=head1 DESCRIPTION

Exports strict L<Type::Tiny> type constraints for validating model IDs,
repository slugs, HTTPS URLs, SHA256 hex digests, license tokens, network
endpoints, and configuration enums throughout L<AI::SaveTheModels>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

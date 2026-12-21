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
  FiniteNonNegNum
);
use Type::Utils -all;
use Types::Standard             qw(Int Num Str);
use POSIX                       qw(isfinite);
use AI::SaveTheModels::Security qw(has_bidi_or_c1 is_unsafe_win_segment);

=for security
Centralizes reusable Type::Tiny constraints shared across Moo attributes,
YAML configuration loading, and CLI option validation so security invariants
are enforced uniformly at module boundaries. All character-class checks that
guard identifiers, repository slugs, licenses, and ports use the `/a` regex
modifier or explicit ASCII `[0-9]` classes so Unicode digits and word
characters cannot bypass ASCII allowlists. Numeric timeouts, delays, and byte
counts additionally enforce `POSIX::isfinite` because `Types::Standard::Num`
accepts `Inf`, `-Inf`, and `NaN` on Perl platforms with IEEE-754 floats.

=cut

# Numeric bounds and IEEE-754 finiteness constraints.
declare PositiveInt, as Int, where { $_ >= 1 }, message {'Must be a positive integer (>= 1)'};

declare NonNegInt, as Int, where { $_ >= 0 }, message {'Must be a non-negative integer (>= 0)'};

# Security invariant (SEC-16): Reject NaN, Inf, and -Inf in numeric timeouts/delays/byte counts.
declare FiniteNonNegNum, as Num,
  where { isfinite($_) && $_ >= 0 },    # Inf >= 0 is true under Num without isfinite()
  message {'Must be a finite non-negative number'};

# Identifier and path-safe filename constraints (delegating Win32/Bidi checks to Security).
declare SafeId, as Str, where {
    length($_) > 0
      && $_ =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/a
      && $_ !~ /\A\.{1,2}\z/
      && !is_unsafe_win_segment($_);
}, message {
    'Unsafe identifier (expected alphanumeric start, chars [A-Za-z0-9._-] only, no Windows reserved names)';
};

# DEFENSIVE: Reserve "models" and "archives" so engine/venv directories never
# collide with top-level model weight or archive storage paths.
declare SafeEngineId, as SafeId, where {
    lc($_) ne 'models' && lc($_) ne 'archives';
}, message {
    'Unsafe or reserved engine/venv identifier (must be a SafeId and not reserved names "models" or "archives")';
};

# Security invariant (SEC-07, SEC-15): Reject Windows ADS/reserved names/trailing dots and
# Unicode C1/Bidi override characters in leaf filenames.
declare SafeFilename, as Str, where {
    length($_) > 0
      && $_ ne '.'
      && $_ ne '..'
      && $_ !~ m{[\\/\x00-\x1f\x7f]}
      && $_ !~ /\A[A-Za-z]:/
      && !has_bidi_or_c1($_)
      && !is_unsafe_win_segment($_);
}, message {
    'Unsafe leaf filename (must not contain path separators, drives, Windows reserved names, or control/Bidi chars)'
};

# URL, digest, repository slug, and license token constraints.
declare HttpsUrl, as Str,
  where { $_ =~ m{\Ahttps://[^\s\x00-\x1f\x7f]+\z}i },
  message {'Must be a valid https:// URL with no whitespace or control characters'};

declare Sha256Hex, as Str,
  where { $_ =~ /\A[0-9a-fA-F]{64}\z/ },
  message {'Must be a 64-character hexadecimal SHA256 digest'};

declare OptionalSha256Hex, as Str,
  where { $_ eq '' || $_ =~ /\A[0-9a-fA-F]{64}\z/ },
  message {'Must be empty or a 64-character hexadecimal SHA256 digest'};

declare RepoSlug, as Str, where {
    if ( $_ =~ m{\A([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)\z}a ) {
        my ( $org, $name ) = ( $1, $2 );
        return
             $org  !~ /\A\.{1,2}\z/
          && $name !~ /\A\.{1,2}\z/
          && !is_unsafe_win_segment($org)
          && !is_unsafe_win_segment($name);
    }
    return 0;
}, message {
    'Must be a valid two-segment org/name repository slug without dot traversal or Windows reserved names'
};

declare LicenseToken, as Str,
  where { $_ =~ /\A[a-z0-9.+_-]+\z/a },
  message {'Must be a lowercase SPDX-style license identifier ([a-z0-9.+_-]+)'};

# Network endpoint and CLI argument constraints.
# Security invariant (SEC-16): Enforce ASCII digits on port numbers.
declare PortNumber, as Int,
  where { $_ =~ /\A[0-9]+\z/ && $_ >= 1 && $_ <= 65535 },
  message {'Port number must be an integer between 1 and 65535'};

declare SafeHost, as Str, where {
    length($_) > 0
      && $_ !~ /[\s\x00-\x1f\x7f]/
      && !has_bidi_or_c1($_)
      && $_ !~ /\A-/;
},
  message {'Host must be non-empty, contain no whitespace/control/Bidi chars, and not begin with -'};

declare SafeCliToken, as Str, where {
    length($_) > 0
      && $_ !~ /[\x00\r\n]/
      && $_ !~ /\A-/;
}, message {'CLI token must be non-empty, free of NUL/CR/LF, and not begin with -'};

# Closed configuration enumeration constraints.
declare ModelKind, as Str, where {
         $_ eq 'hf_gguf'
      || $_ eq 'hf_snapshot'
      || $_ eq 'sd_flux'
      || $_ eq 'sd_single'
      || $_ eq 'whisper'
      || $_ eq 'direct_url'
      || $_ eq 'generic';
}, message {'Unsupported model kind'};

declare BuilderKind, as Str, where {
         $_ eq 'cmake'
      || $_ eq 'cargo'
      || $_ eq 'make'
      || $_ eq 'release_binary'
      || $_ eq 'python_venv'
      || $_ eq 'alien'
      || $_ eq 'system_tool'
      || $_ eq 'none';
}, message {'Unsupported builder kind'};

declare SourceKind, as Str, where {
         $_ eq 'huggingface'
      || $_ eq 'theaidb'
      || $_ eq 'direct_url'
      || $_ eq 'whisper';
}, message {'Unsupported source kind'};

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Types - Type::Tiny type library for AI::SaveTheModels

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Types> distributed as part
of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Types qw(
        SafeId
        SafeEngineId
        SafeFilename
        HttpsUrl
        Sha256Hex
        PortNumber
        FiniteNonNegNum
    );

    has id      => ( is => 'ro', isa => SafeId,          required => 1 );
    has url     => ( is => 'ro', isa => HttpsUrl,        required => 1 );
    has sha256  => ( is => 'ro', isa => Sha256Hex,       required => 1 );
    has port    => ( is => 'ro', isa => PortNumber,      default  => 8080 );
    has timeout => ( is => 'ro', isa => FiniteNonNegNum, default  => 120 );

=head1 DESCRIPTION

C<AI::SaveTheModels::Types> is a L<Type::Library> constraint collection built
on L<Type::Tiny> and L<Types::Standard>. It enforces consistent input
validation across Moo object attributes, configuration loading, transfer
workers, HTTP clients, and CLI commands.

Cross-platform path-segment and terminal-control guards delegate directly to
L<AI::SaveTheModels::Security/is_unsafe_win_segment> and
L<AI::SaveTheModels::Security/has_bidi_or_c1> so runtime validators and type
constraints never drift.

=head1 TYPES

=head2 Numeric Constraints

=over 4

=item C<PositiveInt>

Integer strictly greater than or equal to C<1> (subtype of C<Int>).

=item C<NonNegInt>

Integer greater than or equal to C<0> (subtype of C<Int>).

=item C<FiniteNonNegNum>

Finite non-negative number (subtype of C<Num>). Explicitly checks
C<POSIX::isfinite($_)> to reject IEEE-754 C<NaN>, C<Inf>, and C<-Inf> values
in timeouts, retry delays, and byte-count fields (SEC-16).

=back

=head2 Identifiers, Filenames, and Repository Slugs

=over 4

=item C<SafeId>

ASCII identifier starting with C<[A-Za-z0-9]> and containing only
C<[A-Za-z0-9._-]> (matched with C</a>). Rejects C<.>, C<..>, and any segment
flagged by L<AI::SaveTheModels::Security/is_unsafe_win_segment> (NTFS ADS
colons, trailing dots/spaces, Win32 wildcard/illegal characters, and DOS
reserved device names; SEC-07).

=item C<SafeEngineId>

Subtype of C<SafeId> that additionally forbids the reserved top-level
directory names C<models> and C<archives> (case-insensitive).

=item C<SafeFilename>

Non-empty leaf filename containing no path separators (C</> or C<\>), ASCII
control bytes (C<0x00>–C<0x1F>, C<0x7F>), Windows drive prefixes
(C<X:>), dot traversal segments (C<.>, C<..>), C1/Bidi override characters
(L<AI::SaveTheModels::Security/has_bidi_or_c1>, SEC-15), or unsafe Windows
segments (L<AI::SaveTheModels::Security/is_unsafe_win_segment>, SEC-07).
Interior spaces remain permitted.

=item C<RepoSlug>

Two-segment ASCII repository slug matching C<org/name> where each segment
contains only C<[A-Za-z0-9._-]> (matched with C</a>), is neither C<.> nor
C<..>, and passes L<AI::SaveTheModels::Security/is_unsafe_win_segment>
(SEC-07).

=item C<LicenseToken>

Lowercase ASCII SPDX-style license token matching C<\A[a-z0-9.+_-]+\z> with
C</a>.

=back

=head2 URLs and Cryptographic Digests

=over 4

=item C<HttpsUrl>

Non-empty C<https://> URL (case-insensitive scheme) containing no whitespace
or ASCII control characters (C<0x00>–C<0x1F>, C<0x7F>).

=item C<Sha256Hex>

Exact 64-character hexadecimal SHA-256 digest (C<\A[0-9a-fA-F]{64}\z>).

=item C<OptionalSha256Hex>

Either the empty string C<''> or a valid 64-character hexadecimal SHA-256
digest.

=back

=head2 Network and CLI Token Constraints

=over 4

=item C<PortNumber>

ASCII integer port number in the range C<1>–C<65535>. Enforces
C<\A[0-9]+\z> so non-ASCII Unicode digits cannot bypass validation (SEC-16).

=item C<SafeHost>

Non-empty hostname or IP string containing no whitespace, ASCII control bytes,
or C1/Bidi override characters (L<AI::SaveTheModels::Security/has_bidi_or_c1>),
and not beginning with C<-> (preventing option injection).

=item C<SafeCliToken>

Non-empty string containing no C<NUL>, C<CR>, or C<LF> bytes and not
beginning with C<-> (preventing option injection when passed in argv lists).

=back

=head2 Configuration Enumerations

=over 4

=item C<ModelKind>

One of: C<hf_gguf>, C<hf_snapshot>, C<sd_flux>, C<sd_single>, C<whisper>,
C<direct_url>, C<generic>.

=item C<BuilderKind>

One of: C<cmake>, C<cargo>, C<make>, C<release_binary>, C<python_venv>,
C<alien>, C<system_tool>, C<none>.

=item C<SourceKind>

One of: C<huggingface>, C<theaidb>, C<direct_url>, C<whisper>.

=back

=head1 DIAGNOSTICS

Each failed constraint produces its concise diagnostic string via
L<Type::Tiny>'s C<message> hook (for example,
C<'Must be a finite non-negative number'>,
C<'Port number must be an integer between 1 and 65535'>, or
C<'Unsafe leaf filename (...)'>). Moo attributes and explicit C<assert_valid>
calls propagate these messages as exceptions when invalid values are supplied.

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables or configuration files directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<POSIX> (C<isfinite>).

=item *

CPAN modules: L<Type::Library>, L<Type::Utils>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. All regexes use ASCII-only C</a> or explicit C<[0-9]> classes
for consistent behavior across Perl locales and Unicode string modes.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

C<HttpsUrl> validates scheme and control/whitespace exclusion only; full origin
scoping and redirect validation are performed by L<AI::SaveTheModels::HTTP> and
L<AI::SaveTheModels::Security>.

=item *

C<SafeHost> forbids leading C<-> and control/Bidi/whitespace characters rather
than enforcing full RFC 3986 hostname grammar, allowing IPv4, bracketed IPv6,
and local hostnames.

=back

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENCE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos.

Licensed under the Apache License, Version 2.0 (the "License"); you may not
use this file except in compliance with the License. You may obtain a copy of
the License at L<https://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations under
the License.

=cut

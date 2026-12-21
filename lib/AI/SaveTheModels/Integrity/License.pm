package AI::SaveTheModels::Integrity::License;
# ABSTRACT: Permissive SPDX license allowlist and metadata normalizer

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(Bool HashRef);

my @DEFAULT_PERMISSIVE = qw(
  mit
  apache-2.0
  bsd-2-clause
  bsd-3-clause
  isc
  cc0-1.0
  cc-by-4.0
  bsl-1.0
  zlib
  unlicense
  wtfpl
  cdla-permissive-1.0
  cdla-permissive-2.0
);

has permissive_only => (
    is      => 'ro',
    isa     => Bool,
    default => sub {1},
);

has allowed_licenses => (
    is      => 'ro',
    isa     => HashRef [Bool],
    default => sub {
        return { map { $_ => 1 } @DEFAULT_PERMISSIVE };
    },
);

=for policy
Remote license fields from model cards and API tags are untrusted strings.
`normalize_license` lowercases input, collapses ASCII control characters,
strips leading/trailing whitespace and any `license:` prefix, and enforces
strict SPDX token syntax (`[a-z0-9.+_-]+`). When a repository declares
multiple licenses (dual-licensing), `extract_license` checks `cardData.license`,
top-level `license`, and `tags` in order and prefers the first entry present
in `allowed_licenses` before falling back to the first valid token.

=cut

# Return a shallow copy of the built-in permissive SPDX allowlist.
sub default_permissive_list ($class) {
    return [@DEFAULT_PERMISSIVE];
}

#-----------------------------------------------------------------------------
# Purpose : Normalize an untrusted license token and enforce SPDX character set.
# Args    : $self_or_class - Object instance or class name.
#           $raw           - Raw scalar license string.
# Returns : Lowercased normalized SPDX token, or '' if invalid/non-scalar.
# Throws  : None.
#-----------------------------------------------------------------------------
sub normalize_license ( $self_or_class, $raw ) {
    return '' unless defined $raw && !ref($raw);
    my $lic = lc($raw);
    $lic                  =~ s/[\x00-\x1f\x7f]+/ /g;    # Strip ASCII control bytes before trim
    $lic                  =~ s/\A\s+|\s+\z//g;
    $lic                  =~ s/\Alicense://;
    return '' unless $lic =~ /\A[a-z0-9.+_-]+\z/;
    return $lic;
}

#-----------------------------------------------------------------------------
# Purpose : Construct a policy instance with custom allowlist overrides.
# Args    : $class - Package name.
#           %opts  - Optional named arguments:
#                    permissive_only => Bool (default 1)
#                    licenses        => ArrayRef replacing default allowlist
#                    add_licenses    => ArrayRef merged onto active allowlist
# Returns : New AI::SaveTheModels::Integrity::License instance.
# Throws  : None.
#-----------------------------------------------------------------------------
sub with_overrides ( $class, %opts ) {
    my $permissive = exists $opts{permissive_only} ? ( $opts{permissive_only} ? 1 : 0 ) : 1;
    my %allowed;
    if ( defined $opts{licenses} && @{ $opts{licenses} } ) {
        for my $l ( @{ $opts{licenses} } ) {
            my $n = $class->normalize_license($l);
            $allowed{$n} = 1 if length $n;
        }
    }
    else {
        %allowed = map { $_ => 1 } @DEFAULT_PERMISSIVE;
    }

    for my $extra ( @{ $opts{add_licenses} // [] } ) {
        my $n = $class->normalize_license($extra);
        $allowed{$n} = 1 if length $n;
    }

    return $class->new(
        permissive_only  => $permissive,
        allowed_licenses => \%allowed,
    );
}

#-----------------------------------------------------------------------------
# Purpose : Check whether a license string satisfies the active policy.
# Args    : $self - AI::SaveTheModels::Integrity::License instance.
#           $lic  - Raw license token to evaluate.
# Returns : 1 if allowed (or permissive_only is false), 0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_allowed ( $self, $lic ) {
    return 1 unless $self->permissive_only;
    my $n = $self->normalize_license($lic);
    return ( length($n) && $self->allowed_licenses->{$n} ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Extract and prioritize the effective license from API metadata.
# Args    : $self - AI::SaveTheModels::Integrity::License instance.
#           $item - HashRef representing a remote model metadata record.
# Returns : Normalized SPDX license identifier, or 'none' if absent/invalid.
# Throws  : None.
#-----------------------------------------------------------------------------
sub extract_license ( $self, $item ) {
    return 'none' unless ref($item) eq 'HASH';
    my $allowed = $self->allowed_licenses;

    # 1. cardData.license (scalar or dual-license array prioritizing allowlisted grants)
    if ( ref( $item->{cardData} ) eq 'HASH' && defined $item->{cardData}{license} ) {
        my $val  = $item->{cardData}{license};
        my @vals = grep {length}
          map { $self->normalize_license($_) } ( ref($val) eq 'ARRAY' ? @$val : ($val) );
        if (@vals) {
            for my $n (@vals) { return $n if $allowed->{$n}; }
            return $vals[0];
        }
    }

    # 2. Top-level license field (scalar or array)
    if ( defined $item->{license} ) {
        my $val  = $item->{license};
        my @vals = grep {length}
          map { $self->normalize_license($_) } ( ref($val) eq 'ARRAY' ? @$val : ($val) );
        if (@vals) {
            for my $n (@vals) { return $n if $allowed->{$n}; }
            return $vals[0];
        }
    }

    # 3. tags entries prefixed with 'license:'
    if ( ref( $item->{tags} ) eq 'ARRAY' ) {
        my @tag_lics;
        for my $t ( @{ $item->{tags} } ) {
            if ( defined $t && !ref($t) && $t =~ /\Alicense:/i ) {
                my $n = $self->normalize_license($t);
                push @tag_lics, $n if length $n;
            }
        }
        if (@tag_lics) {
            for my $n (@tag_lics) { return $n if $allowed->{$n}; }
            return $tag_lics[0];
        }
    }

    return 'none';
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Integrity::License - Permissive SPDX license policy engine

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Integrity::License>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Integrity::License;

    my $policy = AI::SaveTheModels::Integrity::License->with_overrides(
        add_licenses => ['openrail'],
    );

    my $lic = $policy->extract_license($hf_model_record);
    if ( !$policy->is_allowed($lic) ) {
        # Skip repository under permissive-only policy
    }

=head1 DESCRIPTION

C<AI::SaveTheModels::Integrity::License> normalizes untrusted remote license
metadata against strict SPDX token syntax (C<\A[a-z0-9.+_-]+\z>), resolves
dual-licensed arrays in favor of allowlisted permissive grants, and enforces
configurable permissive-only filtering across model discovery sources.

The built-in permissive allowlist contains C<mit>, C<apache-2.0>,
C<bsd-2-clause>, C<bsd-3-clause>, C<isc>, C<cc0-1.0>, C<cc-by-4.0>,
C<bsl-1.0>, C<zlib>, C<unlicense>, C<wtfpl>, C<cdla-permissive-1.0>, and
C<cdla-permissive-2.0>.

=head1 ATTRIBUTES

=over 4

=item C<permissive_only>

Read-only boolean controlling whether C<is_allowed> enforces
C<allowed_licenses>. Defaults to C<1>.

=item C<allowed_licenses>

Read-only hashref mapping normalized lowercase SPDX identifiers to true
booleans. Defaults to the built-in permissive list.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< AI::SaveTheModels::Integrity::License->default_permissive_list >>

Returns a new arrayref copy of the built-in permissive SPDX identifiers.

=item C<< normalize_license($raw) >>

Class or instance method that lowercases C<$raw>, replaces ASCII control bytes
with spaces, trims whitespace, strips a leading C<license:> prefix, and returns
the token only if it matches C<\A[a-z0-9.+_-]+\z> (otherwise C<''>).

=item C<< AI::SaveTheModels::Integrity::License->with_overrides(%opts) >>

Constructs a policy instance accepting optional C<permissive_only>,
C<licenses> (replaces default allowlist), and C<add_licenses> (adds extra
tokens onto the active allowlist).

=item C<< $policy->is_allowed($lic) >>

Returns C<1> if C<permissive_only> is false or if C<$lic> normalizes to a
member of C<allowed_licenses>; returns C<0> otherwise.

=item C<< $policy->extract_license($item) >>

Inspects C<< $item->{cardData}{license} >>, C<< $item->{license} >>, and
C<license:>-prefixed entries in C<< $item->{tags} >> in that priority order.
When multiple valid tokens exist in a field, prefers the first allowlisted
token; otherwise returns the first valid token or C<'none'>.

=back

=head1 DIAGNOSTICS

This module never dies on malformed metadata; invalid, non-scalar, or missing
license fields normalize to C<''> (or C<'none'> from C<extract_license>).

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Policy overrides are
passed from configuration or CLI layers via C<with_overrides>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

Compound SPDX expressions containing spaces or parentheses (for example,
C<MIT OR Apache-2.0>) are rejected by the strict single-token regex and
normalize to C<''>.

=back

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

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
    default => sub { 1 },
);

has allowed_licenses => (
    is      => 'ro',
    isa     => HashRef [Bool],
    default => sub {
        return { map { $_ => 1 } @DEFAULT_PERMISSIVE };
    },
);

sub default_permissive_list ($class) {
    return [@DEFAULT_PERMISSIVE];
}

sub normalize_license ( $self_or_class, $raw ) {
    return '' unless defined $raw && !ref($raw);
    my $lic = lc($raw);
    $lic =~ s/[\x00-\x1f\x7f]+/ /g;
    $lic =~ s/\A\s+|\s+\z//g;
    $lic =~ s/\Alicense://;
    return '' unless $lic =~ /\A[a-z0-9.+_-]+\z/;
    return $lic;
}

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

sub is_allowed ( $self, $lic ) {
    return 1 unless $self->permissive_only;
    my $n = $self->normalize_license($lic);
    return ( length($n) && $self->allowed_licenses->{$n} ) ? 1 : 0;
}

sub extract_license ( $self, $item ) {
    return 'none' unless ref($item) eq 'HASH';
    my $allowed = $self->allowed_licenses;

    # 1. cardData.license (scalar or dual-license array prioritizing allowlisted grants)
    if ( ref( $item->{cardData} ) eq 'HASH' && defined $item->{cardData}{license} ) {
        my $val  = $item->{cardData}{license};
        my @vals = grep { length }
          map { $self->normalize_license($_) }
          ( ref($val) eq 'ARRAY' ? @$val : ($val) );
        if (@vals) {
            for my $n (@vals) { return $n if $allowed->{$n}; }
            return $vals[0];
        }
    }

    # 2. Top-level license field (scalar or array)
    if ( defined $item->{license} ) {
        my $val  = $item->{license};
        my @vals = grep { length }
          map { $self->normalize_license($_) }
          ( ref($val) eq 'ARRAY' ? @$val : ($val) );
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

=head1 NAME

AI::SaveTheModels::Integrity::License - Permissive SPDX license policy engine

=head1 DESCRIPTION

Normalizes untrusted remote license metadata against strict SPDX token syntax
(C<^[a-z0-9.+_-]+$>), resolves dual-licensed arrays in favor of allowlisted
permissive grants, and enforces configurable permissive-only policies.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

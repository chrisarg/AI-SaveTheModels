package AI::SaveTheModels::Source::Registry;
# ABSTRACT: Source driver factory and multi-source SHA256 cross-verifier

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(HashRef InstanceOf);

use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Source::DirectURL;
use AI::SaveTheModels::Source::HuggingFace;
use AI::SaveTheModels::Source::TheAIDB;
use AI::SaveTheModels::Source::Whisper;

has http => (
    is      => 'ro',
    isa     => InstanceOf ['AI::SaveTheModels::HTTP'],
    default => sub { AI::SaveTheModels::HTTP->new },
);

has sources_config => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

has _instances => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

=for architecture
Lazy per-registry cache of `AI::SaveTheModels::Role::Source` drivers sharing
a single `AI::SaveTheModels::HTTP` client instance (so TLS settings, timeouts,
and `HF_TOKEN` scoping remain consistent across sources). The `hf` alias maps
to `huggingface`. Both `whisper` and `direct_url` reuse the cached
`huggingface` driver instance so repository tree caches are shared.

=cut

#-----------------------------------------------------------------------------
# Purpose : Return (lazily instantiating and caching) the source driver for a
#           given source identifier.
# Args    : $self - AI::SaveTheModels::Source::Registry instance.
#           $name - Source key ('huggingface', 'hf', 'theaidb', 'whisper', or
#                   'direct_url'; defaults to 'huggingface').
# Returns : Object implementing AI::SaveTheModels::Role::Source.
# Throws  : Dies on unknown source names.
#-----------------------------------------------------------------------------
sub get ( $self, $name ) {
    my $key = lc( $name // 'huggingface' );
    $key = 'huggingface' if $key eq 'hf';
    return $self->_instances->{$key} if exists $self->_instances->{$key};

    my $cfg = $self->sources_config->{$key} // {};
    my $drv;
    if ( $key eq 'huggingface' ) {
        $drv = AI::SaveTheModels::Source::HuggingFace->new(
            http => $self->http,
            ( defined $cfg->{base_url} ? ( base_url => $cfg->{base_url} ) : () ),
        );
    }
    elsif ( $key eq 'theaidb' ) {
        $drv = AI::SaveTheModels::Source::TheAIDB->new(
            http => $self->http,
            ( defined $cfg->{base_url}   ? ( base_url   => $cfg->{base_url} )   : () ),
            ( defined $cfg->{public_key} ? ( public_key => $cfg->{public_key} ) : () ),
            ( defined $cfg->{cache_dir}  ? ( cache_dir  => $cfg->{cache_dir} )  : () ),
        );
    }
    elsif ( $key eq 'whisper' ) {
        $drv = AI::SaveTheModels::Source::Whisper->new( huggingface => $self->get('huggingface'), );
    }
    elsif ( $key eq 'direct_url' ) {
        $drv = AI::SaveTheModels::Source::DirectURL->new(
            http        => $self->http,
            huggingface => $self->get('huggingface'),
        );
    }
    else {
        die "ERROR: Unknown model source '$name'.\n";
    }

    $self->_instances->{$key} = $drv;
    return $drv;
}

#-----------------------------------------------------------------------------
# Purpose : Dispatch file resolution for a model spec to its configured source.
# Args    : $self       - AI::SaveTheModels::Source::Registry instance.
#           $model_spec - Model specification object with a ->source accessor.
#           %opts       - Named options forwarded to $src->resolve_files().
# Returns : Resolution HashRef returned by the driver's resolve_files().
# Throws  : Propagates errors from get() or the source driver.
#-----------------------------------------------------------------------------
sub resolve_model ( $self, $model_spec, %opts ) {
    my $src = $self->get( $model_spec->source );
    return $src->resolve_files( $model_spec, %opts );
}

#-----------------------------------------------------------------------------
# Purpose : Cross-verify a file's SHA256 digest across one or more sources,
#           giving precedence to any MISMATCH over MATCH over UNAVAILABLE.
# Args    : $self          - AI::SaveTheModels::Source::Registry instance.
#           $repo          - Repository slug.
#           $rel_path      - Repository-relative file path.
#           $actual_sha256 - Computed 64-hex SHA256 digest.
#           $source_names  - Optional ArrayRef of source names (default
#                            ['huggingface']).
# Returns : HashRef with keys status ('MISMATCH', 'MATCH', or 'UNAVAILABLE')
#           and sources (HashRef mapping source_name => driver result).
# Throws  : Propagates errors from get() or driver verify_hash().
#-----------------------------------------------------------------------------
sub cross_verify_hash ( $self, $repo, $rel_path, $actual_sha256, $source_names = ['huggingface'] ) {
    my %results;
    my $any_match    = 0;
    my $any_mismatch = 0;

    for my $sname (@$source_names) {
        my $src = $self->get($sname);
        my $res = $src->verify_hash( $repo, $rel_path, $actual_sha256 );
        $results{ $src->source_name } = $res;
        $any_match                    = 1 if $res->{status} eq 'MATCH';
        $any_mismatch                 = 1 if $res->{status} eq 'MISMATCH';
    }

    # Any single mismatch fails the aggregate cross-verification verdict.
    my $overall
      = $any_mismatch ? 'MISMATCH'
      : $any_match    ? 'MATCH'
      :                 'UNAVAILABLE';

    return {
        status  => $overall,
        sources => \%results,
    };
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Source::Registry - Source driver factory and multi-source SHA256 cross-verifier

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Source::Registry> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Source::Registry;

    my $reg = AI::SaveTheModels::Source::Registry->new(
        http           => $http,
        sources_config => {
            theaidb => {
                base_url   => 'https://theaidb.org/api/v1',
                public_key => $ed25519_pubkey,
                cache_dir  => '/var/cache/stm/theaidb',
            },
        },
    );

    my $resolved = $reg->resolve_model( $model_spec, models_dir => '/models' );
    my $verdict  = $reg->cross_verify_hash(
        'org/repo', 'model.gguf', $sha256, [ 'huggingface', 'theaidb' ],
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Source::Registry> lazily constructs and caches
L<AI::SaveTheModels::Role::Source> drivers (C<huggingface>, C<theaidb>,
C<whisper>, and C<direct_url>) sharing a single L<AI::SaveTheModels::HTTP>
client. The C<hf> alias resolves to C<huggingface>. It also coordinates
multi-source SHA256 cross-verification where any C<MISMATCH> from any queried
source overrides C<MATCH> verdicts.

=head1 ATTRIBUTES

=over 4

=item C<http>

Read-only shared L<AI::SaveTheModels::HTTP> client injected into drivers.
Defaults to a new C<AI::SaveTheModels::HTTP> instance.

=item C<sources_config>

Read-only hashref of per-source configuration hashes keyed by canonical source
name (for example, C<base_url>, C<public_key>, and C<cache_dir> under
C<theaidb>). Defaults to C<{}>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $reg->get( $name ) >>

Returns the cached driver instance for C<$name> (mapping C<'hf'> to
C<'huggingface'>), constructing it from C<sources_config> on first request.

=item C<< $reg->resolve_model( $model_spec, %opts ) >>

Looks up the driver for C<< $model_spec->source >> and delegates to its
C<resolve_files> method.

=item C<< $reg->cross_verify_hash( $repo, $rel_path, $actual_sha256, $source_names = ['huggingface'] ) >>

Calls C<verify_hash> on each listed source and aggregates the verdict:
C<'MISMATCH'> if any source disagrees, else C<'MATCH'> if at least one agrees,
else C<'UNAVAILABLE'>. Returns C<< { status => $overall, sources => \%results } >>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Unknown model source 'E<lt>nameE<gt>'.>

Thrown by C<get> when C<$name> is not one of C<huggingface>, C<hf>, C<theaidb>,
C<whisper>, or C<direct_url>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Source-specific settings
are supplied via C<sources_config>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::HTTP>,
L<AI::SaveTheModels::Source::DirectURL>,
L<AI::SaveTheModels::Source::HuggingFace>,
L<AI::SaveTheModels::Source::TheAIDB>,
L<AI::SaveTheModels::Source::Whisper>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

Source drivers are instantiated only for the fixed built-in set; external
plugin registration is not supported.

=item *

C<sources_config-E<gt>{theaidb}> forwards C<base_url>, C<public_key>, and
C<cache_dir>; it does not currently forward C<trust_unsigned_cache>.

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

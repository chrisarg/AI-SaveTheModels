package AI::SaveTheModels::Config::Schema;
# ABSTRACT: Root configuration object for AI::SaveTheModels

use v5.36;

# VERSION

use Moo;
use Types::Standard qw(ArrayRef HashRef InstanceOf Int Str);

=for architecture
Schema is the root immutable configuration container produced by Config::Loader
for both v1 and v2 YAML files. Lookup helpers perform straightforward scans
over the validated EngineSpec and ModelSpec arrays, while `known_repos` also
extracts lowercase `owner/repo` slugs from Hugging Face URLs across companion
Flux asset attributes (`vae_url`, `clip_l_url`, `t5xxl_url`) so `stm scan` can
deduplicate candidates already referenced indirectly.

=cut

has schema_version => (
    is      => 'ro',
    isa     => Int,
    default => sub {2},
);

has source_file => (
    is      => 'ro',
    isa     => Str,
    default => sub {''},
);

has defaults => (
    is      => 'ro',
    isa     => HashRef,
    default => sub {
        {   quant_regex     => '(?i)\\.gguf$',
            exclude_regex   => '',
            archive_engines => 0,
            verify_sources  => ['huggingface'],
        };
    },
);

has sources => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

has engines => (
    is      => 'ro',
    isa     => ArrayRef [ InstanceOf ['AI::SaveTheModels::Config::EngineSpec'] ],
    default => sub { [] },
);

has models => (
    is      => 'ro',
    isa     => ArrayRef [ InstanceOf ['AI::SaveTheModels::Config::ModelSpec'] ],
    default => sub { [] },
);

#-----------------------------------------------------------------------------
# Purpose : Look up an EngineSpec by exact engine identifier.
# Args    : $self - AI::SaveTheModels::Config::Schema instance.
#           $id   - Engine identifier string (undef returns undef).
# Returns : Matching AI::SaveTheModels::Config::EngineSpec, or undef.
# Throws  : None.
#-----------------------------------------------------------------------------
sub engine_by_id ( $self, $id ) {
    return unless defined $id;
    for my $e ( @{ $self->engines } ) {
        return $e if $e->id eq $id;
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Look up a ModelSpec by exact model identifier.
# Args    : $self - AI::SaveTheModels::Config::Schema instance.
#           $id   - Model identifier string (undef returns undef).
# Returns : Matching AI::SaveTheModels::Config::ModelSpec, or undef.
# Throws  : None.
#-----------------------------------------------------------------------------
sub model_by_id ( $self, $id ) {
    return unless defined $id;
    for my $m ( @{ $self->models } ) {
        return $m if $m->id eq $id;
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Filter configured models either by explicit model IDs or by tier
#           names (`all` returns every model).
# Args    : $self - AI::SaveTheModels::Config::Schema instance.
#           %opts - Optional selectors:
#                   models => ArrayRef[Str] explicit IDs (takes precedence)
#                   tiers  => ArrayRef[Str] tier filter (default ['all'])
# Returns : ArrayRef of matching AI::SaveTheModels::Config::ModelSpec objects.
# Throws  : None.
#-----------------------------------------------------------------------------
sub select_models ( $self, %opts ) {
    my @model_ids = grep { defined && length } @{ $opts{models} // [] };
    if (@model_ids) {
        my %want = map { $_ => 1 } @model_ids;
        return [ grep { $want{ $_->id } } @{ $self->models } ];
    }

    my @tiers     = grep { defined && length } @{ $opts{tiers} // ['all'] };
    my %want_tier = map  { $_ => 1 } @tiers;
    return [ @{ $self->models } ] if $want_tier{all} || !@tiers;
    return [ grep { $want_tier{ $_->tier } } @{ $self->models } ];
}

#-----------------------------------------------------------------------------
# Purpose : Build a lowercase `owner/repo` lookup map covering direct `repo`
#           fields and Hugging Face URLs in model/companion asset fields.
# Args    : $self - AI::SaveTheModels::Config::Schema instance.
# Returns : HashRef mapping lowercase `owner/repo` slug => ModelSpec object.
# Throws  : None.
#-----------------------------------------------------------------------------
sub known_repos ($self) {
    my %known;
    for my $m ( @{ $self->models } ) {
        $known{ lc( $m->repo ) } = $m if defined $m->repo && length $m->repo;
        for my $attr (qw(model_url vae_url clip_l_url t5xxl_url)) {
            my $u = $m->$attr;
            if ( defined $u && $u =~ m{huggingface\.co/([^/]+/[^/?#]+)}i ) {
                $known{ lc($1) } = $m;
            }
        }
    }
    return \%known;
}

# Return a HashRef set of all configured model identifiers.
sub known_model_ids ($self) {
    return { map { $_->id => 1 } @{ $self->models } };
}

# Return an ArrayRef of EngineSpec objects built by non-Python builders.
sub native_engines ($self) {
    return [ grep { $_->builder ne 'python_venv' } @{ $self->engines } ];
}

# Return an ArrayRef of EngineSpec objects using the `python_venv` builder.
sub python_engines ($self) {
    return [ grep { $_->builder eq 'python_venv' } @{ $self->engines } ];
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Config::Schema - Root configuration object for AI::SaveTheModels

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Config::Schema>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Config::Loader;

    my $schema = AI::SaveTheModels::Config::Loader->load_file('ai_config.yaml');

    my $engine = $schema->engine_by_id('llama.cpp');
    my $small  = $schema->select_models( tiers => ['small'] );
    my $repos  = $schema->known_repos;

=head1 DESCRIPTION

C<AI::SaveTheModels::Config::Schema> is the normalized root configuration
container returned by L<AI::SaveTheModels::Config::Loader>. It groups global
C<defaults>, per-source configuration hashes (C<sources>), validated
L<AI::SaveTheModels::Config::EngineSpec> objects, and validated
L<AI::SaveTheModels::Config::ModelSpec> objects, along with query helpers for
filtering and deduplication.

=head1 ATTRIBUTES

All attributes are read-only (C<< is => 'ro' >>).

=over 4

=item C<schema_version>

C<Int>, default C<2>. Detected or declared schema version (C<1> for legacy
C<infra:>/C<python:> files, C<2> for C<engines:> files).

=item C<source_file>

C<Str>, default C<''>. Origin file path recorded when loaded from disk.

=item C<defaults>

C<HashRef>, defaulting to:

    {
        quant_regex     => '(?i)\\.gguf$',
        exclude_regex   => '',
        archive_engines => 0,
        verify_sources  => ['huggingface'],
    }

=item C<sources>

C<HashRef>, default C<{}>. Raw per-source configuration mappings keyed by
source name (for example C<theaidb>).

=item C<engines>

C<ArrayRef[InstanceOf['AI::SaveTheModels::Config::EngineSpec']]>, default
C<[]>. Normalized engine definitions.

=item C<models>

C<ArrayRef[InstanceOf['AI::SaveTheModels::Config::ModelSpec']]>, default
C<[]>. Normalized model catalog definitions.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $schema->engine_by_id($id) >>

Returns the first L<AI::SaveTheModels::Config::EngineSpec> whose C<id> equals
C<$id>, or C<undef> if C<$id> is undefined or not found.

=item C<< $schema->model_by_id($id) >>

Returns the first L<AI::SaveTheModels::Config::ModelSpec> whose C<id> equals
C<$id>, or C<undef> if C<$id> is undefined or not found.

=item C<< $schema->select_models(%opts) >>

Returns an arrayref of matching L<AI::SaveTheModels::Config::ModelSpec>
objects. When C<models> contains non-empty ID strings, it takes precedence
over C<tiers>. Otherwise filters by C<tiers> (default C<['all']>).

=item C<< $schema->known_repos >>

Returns a hashref mapping lowercase C<owner/repo> slugs to their
L<AI::SaveTheModels::Config::ModelSpec>. Covers both direct C<repo> fields and
Hugging Face URLs found in C<model_url>, C<vae_url>, C<clip_l_url>, and
C<t5xxl_url>.

=item C<< $schema->known_model_ids >>

Returns a hashref set (C<< id => 1 >>) of all configured model IDs.

=item C<< $schema->native_engines >>

Returns an arrayref of engine specs whose C<builder> is not C<'python_venv'>.

=item C<< $schema->python_engines >>

Returns an arrayref of engine specs whose C<builder> is C<'python_venv'>.

=back

=head1 DIAGNOSTICS

Type constraint errors thrown by L<Moo>/L<Type::Tiny> during C<new()>
indicate malformed top-level structures or elements that are not
C<EngineSpec>/C<ModelSpec> instances. Lookup helpers do not throw.

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no files or environment variables directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<Types::Standard>.

=item *

Distribution value objects: L<AI::SaveTheModels::Config::EngineSpec>,
L<AI::SaveTheModels::Config::ModelSpec> (referenced by type constraint).

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

Container attributes are shallowly immutable; callers must avoid mutating the
returned arrayrefs or hashrefs in place.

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

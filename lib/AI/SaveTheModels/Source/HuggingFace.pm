package AI::SaveTheModels::Source::HuggingFace;
# ABSTRACT: Hugging Face Hub source driver (API discovery, tree resolution, lfs.oid)

use v5.36;

# VERSION

use Moo;
use Feature::Compat::Try;
use File::Spec;
use Types::Standard qw(HashRef InstanceOf Str);

use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::License;
use AI::SaveTheModels::Security qw(
  assert_https_url
  compile_regex
  make_id
  rel_to_local
  safe_filename
  safe_name
  safe_repo
  sanitize_print
  uri_escape_path
  url_encode
);

with 'AI::SaveTheModels::Role::Source';

has http => (
    is      => 'ro',
    isa     => InstanceOf ['AI::SaveTheModels::HTTP'],
    default => sub { AI::SaveTheModels::HTTP->new },
);

has base_url => (
    is      => 'ro',
    isa     => Str,
    default => sub {'https://huggingface.co'},
);

has _tree_cache => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

=for protocol
Queries the Hugging Face Hub REST API under `base_url` (default
`https://huggingface.co`): `/api/models/<repo>/tree/<rev>?recursive=true` for
memoized recursive file listings (keyed by `"$repo\0$rev"` in `_tree_cache`),
`/api/models?...` for catalog discovery across the Cartesian product of
`authors` and `searches`, and `/<repo>/resolve/<rev>/<path>` for artifact
downloads and `HEAD` size probes. Git revisions are rejected if they contain
whitespace/control bytes, start with `-`, or contain `..`. LFS SHA256 digests
(`lfs.oid`) are kept only when matching 64 lowercase hex digits, and byte
sizes from JSON or `Content-Length` normalize strictly to ASCII non-negative
integers (`SEC-16`). Note that `resolve_url_meta` matches only canonical
`https://huggingface.co/<owner>/<name>/resolve/<rev>/<path>` URLs when
attempting tree-API metadata lookup before falling back to HTTP `HEAD`.

=cut

# Role::Source identifier accessor.
sub source_name ($self) { return 'huggingface'; }

#-----------------------------------------------------------------------------
# Purpose : Clear the in-memory memoized recursive file tree cache.
# Args    : $self - AI::SaveTheModels::Source::HuggingFace instance.
# Returns : Nothing (undef).
# Throws  : Nothing directly.
#-----------------------------------------------------------------------------
sub clear_cache ($self) {
    %{ $self->_tree_cache } = ();
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Fetch and memoize the recursive file listing for a Hugging Face
#           model repository and revision, normalizing LFS digests and sizes.
# Args    : $self - AI::SaveTheModels::Source::HuggingFace instance.
#           $repo - Repository slug ('owner/name', validated by safe_repo).
#           $rev  - Git revision/branch/tag name (default 'main').
# Returns : ArrayRef of HashRefs { path, size, sha256 } for file entries.
# Throws  : Dies on invalid repo slug, unsafe revision, HTTP/JSON failure, or
#           non-array tree API response.
#-----------------------------------------------------------------------------
sub list_files_recursive ( $self, $repo, $rev = 'main' ) {
    # Phase 1: Validate repo slug and revision; serve memoized entry if present.
    die "ERROR: Invalid Hugging Face repo '" . sanitize_print( $repo // '' ) . "'\n"
      unless safe_repo($repo);
    $rev //= 'main';
    die "ERROR: Unsafe git revision '" . sanitize_print($rev) . "'\n"
      if $rev =~ m{[\s\x00-\x1f\x7f]} || $rev =~ /\A-/ || $rev =~ /\.\./;

    my $cache_key = "$repo\0$rev";
    return $self->_tree_cache->{$cache_key}
      if exists $self->_tree_cache->{$cache_key};

    # Phase 2: Query recursive tree endpoint and assert array shape.
    my $url
      = $self->base_url . "/api/models/$repo/tree/" . uri_escape_path($rev) . '?recursive=true';
    my $tree = $self->http->get_json($url);
    die "ERROR: Unexpected JSON response from HF tree API for '$repo'\n"
      unless ref($tree) eq 'ARRAY';

    # Phase 3: Filter to file entries and normalize SHA256 OIDs and byte sizes.
    my @files;
    for my $entry (@$tree) {
        next unless ref($entry) eq 'HASH' && ( $entry->{type} // '' ) eq 'file';
        my $lfs = ref( $entry->{lfs} ) eq 'HASH' ? $entry->{lfs} : {};
        my $oid = lc( $lfs->{oid} // '' );
        $oid = '' unless $oid =~ /\A[0-9a-f]{64}\z/;
        my $raw_sz = $lfs->{size} // $entry->{size};
       # Security invariant (SEC-16): Normalize remote file size strictly to ASCII non-negative int.
        my $sz
          = ( defined($raw_sz) && !ref($raw_sz) && $raw_sz =~ /\A[0-9]+\z/ )
          ? ( $raw_sz + 0 )
          : undef;
        push @files,
          { path   => $entry->{path} // '',
            size   => $sz,
            sha256 => $oid,
          };
    }

    $self->_tree_cache->{$cache_key} = \@files;
    return \@files;
}

#-----------------------------------------------------------------------------
# Purpose : Filter repository file entries to matching GGUF weights while
#           excluding mmproj artifacts and optional exclude_regex patterns.
# Args    : $self       - AI::SaveTheModels::Source::HuggingFace instance.
#           $entries    - ArrayRef of file entry HashRefs from list_files_recursive.
#           $model_spec - Model spec object with quant_regex / exclude_regex.
#           $defaults   - Optional defaults HashRef (default {}).
# Returns : ArrayRef of matching file entry HashRefs.
# Throws  : Dies via compile_regex on invalid/unsafe regex patterns.
#-----------------------------------------------------------------------------
sub filter_ggufs ( $self, $entries, $model_spec, $defaults = {} ) {
    my $q_pat  = $model_spec->quant_regex   // $defaults->{quant_regex}   // '(?i)\.gguf$';
    my $ex_pat = $model_spec->exclude_regex // $defaults->{exclude_regex} // '';

    my $q_qr  = compile_regex( 'quant_regex',   $q_pat );
    my $ex_qr = compile_regex( 'exclude_regex', $ex_pat );

    my @matched = grep { $_->{path} =~ $q_qr && $_->{path} !~ /mmproj/i } @$entries;
    @matched = grep { $_->{path} !~ $ex_qr } @matched if defined $ex_qr;
    return \@matched;
}

#-----------------------------------------------------------------------------
# Purpose : Probe an HTTPS URL via HEAD and parse its Content-Length header.
# Args    : $self - AI::SaveTheModels::Source::HuggingFace instance.
#           $url  - Target HTTPS URL.
# Returns : Non-negative integer byte size, or undef if unavailable/invalid.
# Throws  : Dies if $url is not HTTPS.
#-----------------------------------------------------------------------------
sub remote_url_size ( $self, $url ) {
    assert_https_url($url);
    my $res = $self->http->head($url);
    return unless $res && $res->{success};
    my $cl = $res->{headers}{'content-length'};
    $cl = $cl->[-1] if ref($cl) eq 'ARRAY';    # Use final header if server repeated it
    return ( defined $cl && !ref($cl) && $cl =~ /\A([0-9]+)\z/ ) ? ( $1 + 0 ) : undef;
}

#-----------------------------------------------------------------------------
# Purpose : Resolve size and SHA256 for a Hugging Face resolve URL via the
#           cached tree API, falling back to HTTP HEAD when unavailable.
# Args    : $self         - AI::SaveTheModels::Source::HuggingFace instance.
#           $url          - Target HTTPS URL.
#           $explicit_sha - Optional caller-pinned SHA256 hex digest (default '').
# Returns : 2-element list: ( $size_or_undef, $sha256_or_empty ).
# Throws  : Dies if $url is not HTTPS.
#-----------------------------------------------------------------------------
sub resolve_url_meta ( $self, $url, $explicit_sha = '' ) {
    assert_https_url($url);
    my $sha = lc( $explicit_sha // '' );
    $sha = '' unless $sha =~ /\A[0-9a-f]{64}\z/;

    # Attempt tree API lookup for canonical huggingface.co resolve URLs.
    if ( $url =~ m{\Ahttps://huggingface\.co/([^/]+/[^/]+)/resolve/([^/]+)/(.+?)(?:\?.*)?\z}i ) {
        my ( $repo, $rev, $rel ) = ( $1, $2, $3 );
        $rel =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
        if ( safe_repo($repo) ) {
            my $files;
            try { $files = $self->list_files_recursive( $repo, $rev ); }
            catch ($e) { $files = undef; }
            if ($files) {
                my ($hit) = grep { $_->{path} eq $rel } @$files;
                if ($hit) {
                    return ( $hit->{size}, length($sha) ? $sha : $hit->{sha256} );
                }
            }
        }
    }

    return ( $self->remote_url_size($url), $sha );
}

#-----------------------------------------------------------------------------
# Purpose : Map a normalized tree API file entry into a download queue item
#           with root-contained destination path via rel_to_local.
# Args    : $self  - AI::SaveTheModels::Source::HuggingFace instance.
#           $id    - Validated model ID.
#           $repo  - Validated repository slug.
#           $rev   - Git revision string.
#           $m_dir - Model destination directory.
#           $f     - Normalized file entry HashRef { path, size, sha256 }.
# Returns : Download item HashRef.
# Throws  : Dies via rel_to_local on path traversal or unsafe path segments.
#-----------------------------------------------------------------------------
sub _file_to_item ( $self, $id, $repo, $rev, $m_dir, $f ) {
    return {
        model_id => $id,
        source   => $self->source_name,
        repo     => $repo,
        rel_path => $f->{path},
        url      => $self->base_url
          . "/$repo/resolve/"
          . uri_escape_path($rev) . '/'
          . uri_escape_path( $f->{path} ),
        dest   => rel_to_local( $m_dir, $f->{path} ),
        size   => $f->{size},
        sha256 => $f->{sha256} // '',
    };
}

#-----------------------------------------------------------------------------
# Purpose : Resolve a Hugging Face model spec (hf_snapshot, hf_gguf, sd_flux,
#           sd_single, or direct_url) into download items and aux paths.
# Args    : $self       - AI::SaveTheModels::Source::HuggingFace instance.
#           $model_spec - Model spec object.
#           %opts       - Optional named arguments:
#                         models_dir => Base destination directory (default '.')
#                         defaults   => Catalog defaults HashRef (default {})
# Returns : HashRef with keys files, model_dir, default_file, mmproj, and aux.
# Throws  : Dies on missing required fields, unsupported model kind, invalid
#           repo/filename, regex errors, or HTTP/JSON errors.
#-----------------------------------------------------------------------------
sub resolve_files ( $self, $model_spec, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $defaults   = $opts{defaults}   // {};
    my $id         = safe_name( $model_spec->id, 'model id' );
    my $m_dir      = File::Spec->catdir( $models_dir, $id );
    my $kind       = $model_spec->kind;
    my $rev        = $model_spec->rev // 'main';

    # Mode 1: Full repository snapshot.
    if ( $kind eq 'hf_snapshot' ) {
        my $repo = $model_spec->repo
          or die "ERROR: Model '$id' (hf_snapshot) requires 'repo'.\n";
        my $all   = $self->list_files_recursive( $repo, $rev );
        my @items = map { $self->_file_to_item( $id, $repo, $rev, $m_dir, $_ ) } @$all;
        return {
            files        => \@items,
            model_dir    => $m_dir,
            default_file => $m_dir,
            mmproj       => '',
            aux          => {},
        };
    }

    # Mode 2: Quantized GGUF weights plus optional vision mmproj projector.
    if ( $kind eq 'hf_gguf' ) {
        my $repo = $model_spec->repo
          or die "ERROR: Model '$id' (hf_gguf) requires 'repo'.\n";
        my $all   = $self->list_files_recursive( $repo, $rev );
        my $ggufs = $self->filter_ggufs( $all, $model_spec, $defaults );
        my $mm_qr = compile_regex( 'mmproj', $model_spec->mmproj // '' );
        my @mm    = defined($mm_qr) ? ( grep { $_->{path} =~ $mm_qr } @$all ) : ();

        my $def_qr       = compile_regex( 'default_quant', $model_spec->default_quant // '' );
        my $default_file = '';
        my @items;

        for my $f (@$ggufs) {
            my $it = $self->_file_to_item( $id, $repo, $rev, $m_dir, $f );
            push @items, $it;
            $default_file = $it->{dest}
              if !$default_file && defined($def_qr) && $f->{path} =~ $def_qr;
        }
        $default_file ||= $items[0]{dest} if @items;

        my $mmproj_dest = '';
        for my $f (@mm) {
            my $it = $self->_file_to_item( $id, $repo, $rev, $m_dir, $f );
            push @items, $it;
            $mmproj_dest ||= $it->{dest};
        }

        return {
            files        => \@items,
            model_dir    => $m_dir,
            default_file => $default_file // '',
            mmproj       => $mmproj_dest,
            aux          => {},
        };
    }

    # Mode 3: FLUX/SD GGUF UNet plus optional VAE, CLIP-L, and T5-XXL aux files.
    if ( $kind eq 'sd_flux' ) {
        my $repo = $model_spec->repo
          or die "ERROR: Model '$id' (sd_flux) requires 'repo'.\n";
        my $all   = $self->list_files_recursive( $repo, $rev );
        my $ggufs = $self->filter_ggufs( $all, $model_spec, $defaults );

        my $def_qr       = compile_regex( 'default_quant', $model_spec->default_quant // '' );
        my $default_unet = '';
        my @items;

        for my $f (@$ggufs) {
            my $it = $self->_file_to_item( $id, $repo, $rev, $m_dir, $f );
            push @items, $it;
            $default_unet = $it->{dest}
              if !$default_unet && defined($def_qr) && $f->{path} =~ $def_qr;
        }
        $default_unet ||= $items[0]{dest} if @items;

        my %aux;
        for my $spec (
            [ vae    => 'ae.safetensors',     $model_spec->vae_url,    $model_spec->vae_sha256 ],
            [ clip_l => 'clip_l.safetensors', $model_spec->clip_l_url, $model_spec->clip_l_sha256 ],
            [ t5xxl  => 't5xxl-Q4_K_M.gguf',  $model_spec->t5xxl_url,  $model_spec->t5xxl_sha256 ],
          )
        {
            my ( $key, $fname, $url, $exp_sha ) = @$spec;
            next unless defined $url && length $url;
            my ( $sz, $sha ) = $self->resolve_url_meta( $url, $exp_sha );
            my $dest = File::Spec->catfile( $m_dir, $fname );
            $aux{$key} = $dest;
            push @items,
              { model_id => $id,
                source   => $self->source_name,
                repo     => $repo,
                rel_path => $fname,
                url      => $url,
                dest     => $dest,
                size     => $sz,
                sha256   => $sha // '',
              };
        }

        return {
            files        => \@items,
            model_dir    => $m_dir,
            default_file => $default_unet // '',
            mmproj       => '',
            aux          => \%aux,
        };
    }

    # Mode 4: Single-file artifact backed by a Hugging Face URL.
    if ( $kind eq 'sd_single' || $kind eq 'direct_url' ) {
        my $url = $model_spec->model_url
          or die "ERROR: Model '$id' ($kind) requires 'model_url'.\n";
        my $fname = safe_filename( $model_spec->filename, "$kind filename" );
        my $dest  = File::Spec->catfile( $m_dir, $fname );
        my ( $sz, $sha ) = $self->resolve_url_meta( $url, $model_spec->sha256 );
        return {
            files => [
                {   model_id => $id,
                    source   => $self->source_name,
                    repo     => $model_spec->repo // '',
                    rel_path => $fname,
                    url      => $url,
                    dest     => $dest,
                    size     => $sz,
                    sha256   => $sha // '',
                }
            ],
            model_dir    => $m_dir,
            default_file => $dest,
            mmproj       => '',
            aux          => {},
        };
    }

    die "ERROR: HuggingFace source cannot resolve model kind '$kind' for '$id'.\n";
}

#-----------------------------------------------------------------------------
# Purpose : Quickly classify a discovered repo as hf_gguf or hf_snapshot
#           without making an extra tree API request.
# Args    : $repo - Repository slug.
#           $item - Raw API model metadata HashRef.
# Returns : 'hf_gguf' or 'hf_snapshot'.
# Throws  : Nothing directly.
#-----------------------------------------------------------------------------
sub _infer_kind_fast ( $repo, $item ) {
    return 'hf_gguf' if $repo =~ /gguf/i;
    return 'hf_gguf'
      if ref( $item->{tags} ) eq 'ARRAY'
      && grep { defined $_ && !ref($_) && lc($_) eq 'gguf' } @{ $item->{tags} };
    return 'hf_snapshot';
}

#-----------------------------------------------------------------------------
# Purpose : Query the Hugging Face Hub API to discover candidate repositories
#           filtered by gating, license policy, known repos, and regexes.
# Args    : $self - AI::SaveTheModels::Source::HuggingFace instance.
#           %opts - Optional named arguments (authors, searches, filters,
#                   limit, sort, include_gated, inspect_files, tier, kind,
#                   api_license_filter, known_repos, known_ids,
#                   license_policy, match, exclude).
# Returns : HashRef with keys candidates, stats, warnings, and queries.
# Throws  : Dies via compile_regex on invalid match/exclude regexes; network
#           and JSON failures are recorded in warnings.
#-----------------------------------------------------------------------------
sub discover ( $self, %opts ) {
    # Phase 1: Normalize discovery parameters and compile filter regexes.
    my @authors  = @{ $opts{authors}  // [] };
    my @searches = @{ $opts{searches} // [] };
    my @filters  = @{ $opts{filters}  // [] };
    my $limit    = int( $opts{limit}  // 50 );
    $limit = 1 if $limit < 1;
    my $sort          = $opts{sort} // 'lastModified';
    my $include_gated = $opts{include_gated} ? 1 : 0;
    my $inspect_files = $opts{inspect_files} ? 1 : 0;
    my $tier          = $opts{tier} // 'sweetspot';
    my $kind_default  = $opts{kind} // 'auto';
    my $api_lic_flt   = $opts{api_license_filter} ? 1 : 0;
    my $known_repos   = $opts{known_repos} // {};
    my $known_ids     = { %{ $opts{known_ids} // {} } };

    my $policy     = $opts{license_policy} // AI::SaveTheModels::Integrity::License->new;
    my $match_qr   = compile_regex( 'match',   $opts{match}   // '' );
    my $exclude_qr = compile_regex( 'exclude', $opts{exclude} // '' );

    # Phase 2: Build query URLs for the authors x searches matrix.
    my @queries;
    for my $a ( @authors ? @authors : (undef) ) {
        for my $s ( @searches ? @searches : (undef) ) {
            my @qs = ( 'limit=' . $limit, 'sort=' . url_encode($sort) );
            push @qs, 'author=' . url_encode($a) if defined $a && length $a;
            push @qs, 'search=' . url_encode($s) if defined $s && length $s;
            push @qs, map { 'filter=' . url_encode($_) } @filters;
            if ( $policy->permissive_only && $api_lic_flt ) {
                push @qs, map { 'filter=' . url_encode("license:$_") }
                  sort keys %{ $policy->allowed_licenses };
            }
            push @queries, $self->base_url . '/api/models?' . join( '&', @qs );
        }
    }

    # Phase 3: Execute queries, deduplicate, apply policy filters, and shape output.
    my ( %seen, @candidates, @warnings );
    my %stats = map { $_ => 0 } qw(known gated license regex candidates total_bytes);

    for my $q_url (@queries) {
        my $rows;
        try {
            $rows = $self->http->get_json($q_url);
        }
        catch ($e) {
            chomp $e;
            push @warnings, "Query failed (" . sanitize_print($q_url) . "): " . sanitize_print($e);
            next;
        }
        if ( ref($rows) ne 'ARRAY' ) {
            push @warnings, "Unexpected JSON from $q_url";
            next;
        }

        for my $item (@$rows) {
            next unless ref($item) eq 'HASH';
            my $repo = $item->{id} // '';
            next unless safe_repo($repo);
            my $lc_repo = lc($repo);

            if ( $known_repos->{$lc_repo} ) {
                $stats{known}++ unless $seen{$lc_repo};
                next;
            }
            next if $seen{$lc_repo}++;

            if ( !$include_gated && $item->{gated} ) {
                $stats{gated}++;
                next;
            }

            my $lic = $policy->extract_license($item);
            if ( !$policy->is_allowed($lic) ) {
                $stats{license}++;
                next;
            }

            if ( defined($match_qr) && $repo !~ $match_qr ) {
                $stats{regex}++;
                next;
            }
            if ( defined($exclude_qr) && $repo =~ $exclude_qr ) {
                $stats{regex}++;
                next;
            }

            my ( $has_gguf, $file_count, $tree_bytes ) = ( undef, 0, 0 );
            if ($inspect_files) {
                try {
                    my $files = $self->list_files_recursive($repo);
                    $has_gguf   = 0;
                    $file_count = scalar(@$files);
                    for my $f (@$files) {
                        $has_gguf = 1 if $f->{path} =~ /\.gguf\z/i;
                        $tree_bytes += $f->{size} // 0;
                    }
                }
                catch ($e) {
                    chomp $e;
                    push @warnings,
                      "Tree inspect failed (" . sanitize_print($repo) . "): " . sanitize_print($e);
                }
            }

            my $kind
              = ( $kind_default ne 'auto' ) ? $kind_default
              : defined($has_gguf)          ? ( $has_gguf ? 'hf_gguf' : 'hf_snapshot' )
              :                               _infer_kind_fast( $repo, $item );

            # Deduplicate generated model IDs with numeric suffixes.
            my $base_id = make_id($repo);
            my $id      = $base_id;
            my $suffix  = 2;
            $id = "$base_id-" . $suffix++ while $known_ids->{$id};
            $known_ids->{$id} = 1;

            my %entry = (
                id            => $id,
                tier          => $tier,
                kind          => $kind,
                source        => 'huggingface',
                repo          => $repo,
                license       => $lic,
                last_modified => sanitize_print( $item->{lastModified} // 'unknown' ),
                file_count    => $file_count,
                total_bytes   => $tree_bytes,
            );
            if ( $kind eq 'hf_gguf' ) {
                $entry{default_quant} = '(?i)(?:UD-Q4_K_XL|Q4_K_M).*\.gguf$';
                $entry{flags}         = '-ngl 99 -fa on';
            }

            push @candidates, \%entry;
            $stats{candidates}++;
            $stats{total_bytes} += $tree_bytes;
        }
    }

    return {
        candidates => \@candidates,
        stats      => \%stats,
        warnings   => \@warnings,
        queries    => \@queries,
    };
}

#-----------------------------------------------------------------------------
# Purpose : Cross-check an expected SHA256 digest against the Hugging Face tree
#           API's lfs.oid metadata for a specific repository file.
# Args    : $self            - AI::SaveTheModels::Source::HuggingFace instance.
#           $repo            - Repository slug.
#           $rel_path        - Repository-relative file path.
#           $expected_sha256 - Expected 64-hex SHA256 digest.
#           %opts            - Optional named arguments: rev => (default 'main').
# Returns : HashRef with status ('MATCH', 'MISMATCH', or 'UNAVAILABLE'),
#           source, remote, and (when available) expected and size.
# Throws  : Propagates validation/HTTP errors from list_files_recursive().
#-----------------------------------------------------------------------------
sub verify_hash ( $self, $repo, $rel_path, $expected_sha256, %opts ) {
    my $rev   = $opts{rev} // 'main';
    my $files = $self->list_files_recursive( $repo, $rev );
    my ($hit) = grep { $_->{path} eq $rel_path } @$files;
    return { status => 'UNAVAILABLE', source => $self->source_name, remote => '' }
      unless $hit && length( $hit->{sha256} // '' );

    my $exp = lc( $expected_sha256 // '' );
    my $rem = lc( $hit->{sha256} );
    return {
        status   => ( length($exp) && $exp eq $rem ) ? 'MATCH' : 'MISMATCH',
        source   => $self->source_name,
        expected => $exp,
        remote   => $rem,
        size     => $hit->{size},
    };
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Source::HuggingFace - Hugging Face Hub source driver (API discovery, tree resolution, lfs.oid)

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Source::HuggingFace>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Source::HuggingFace;

    my $hf = AI::SaveTheModels::Source::HuggingFace->new;

    my $files = $hf->list_files_recursive('org/model-gguf', 'main');
    my $check = $hf->verify_hash( 'org/model-gguf', 'model-Q4_K_M.gguf', $sha256 );
    my $found = $hf->discover(
        authors  => ['org'],
        searches => ['gguf'],
        limit    => 25,
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Source::HuggingFace> implements
L<AI::SaveTheModels::Role::Source> for the Hugging Face Hub REST API. It
provides memoized recursive repository tree listing with C<lfs.oid> SHA256
extraction, GGUF and vision C<mmproj> filtering, resolution of C<hf_snapshot>,
C<hf_gguf>, C<sd_flux>, C<sd_single>, and C<direct_url> model specifications,
permissive-license-aware catalog discovery, and remote SHA256 verification.

=head1 ATTRIBUTES

=over 4

=item C<http>

Read-only L<AI::SaveTheModels::HTTP> client used for API and C<HEAD> requests.
Defaults to a new C<AI::SaveTheModels::HTTP> instance.

=item C<base_url>

Read-only base URL of the Hugging Face Hub API. Defaults to
C<'https://huggingface.co'>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $hf->source_name >>

Returns C<'huggingface'>.

=item C<< $hf->clear_cache >>

Empties the in-memory memoized repository tree cache.

=item C<< $hf->list_files_recursive( $repo, $rev = 'main' ) >>

Fetches (or returns cached) file entries C<{ path, size, sha256 }> from
C</api/models/E<lt>repoE<gt>/tree/E<lt>revE<gt>?recursive=true>. Normalizes
C<lfs.oid> to 64 lowercase hex digits (or C<''>) and file sizes strictly to
non-negative ASCII integers (or C<undef>).

=item C<< $hf->filter_ggufs( $entries, $model_spec, $defaults = {} ) >>

Filters tree entries using C<quant_regex> (default C<(?i)\.gguf$>), excluding
C<mmproj> paths and any optional C<exclude_regex>.

=item C<< $hf->remote_url_size( $url ) >>

Issues an HTTP C<HEAD> request and returns the parsed non-negative ASCII
C<Content-Length>, or C<undef> if unavailable.

=item C<< $hf->resolve_url_meta( $url, $explicit_sha = '' ) >>

Attempts tree-API lookup for canonical
C<https://huggingface.co/E<lt>ownerE<gt>/E<lt>nameE<gt>/resolve/E<lt>revE<gt>/E<lt>pathE<gt>>
URLs, falling back to C<remote_url_size> when the tree API does not yield a
match.

=item C<< $hf->resolve_files( $model_spec, %opts ) >>

Resolves C<hf_snapshot>, C<hf_gguf>, C<sd_flux>, C<sd_single>, or C<direct_url>
specs into a hashref with keys C<files>, C<model_dir>, C<default_file>,
C<mmproj>, and C<aux>.

=item C<< $hf->discover( %opts ) >>

Queries C</api/models> across C<authors> and C<searches>, deduplicates repos
and generated IDs, filters gated/license/regex mismatches, and optionally
inspects recursive trees. Returns a hashref with keys C<candidates>, C<stats>,
C<warnings>, and C<queries>.

=item C<< $hf->verify_hash( $repo, $rel_path, $expected_sha256, %opts ) >>

Compares C<$expected_sha256> against the remote C<lfs.oid> for C<$rel_path> at
C<< $opts{rev} // 'main' >>. Returns C<status> of C<'MATCH'>, C<'MISMATCH'>, or
C<'UNAVAILABLE'>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Invalid Hugging Face repo 'E<lt>repoE<gt>'>

Thrown when C<$repo> fails L<AI::SaveTheModels::Security/safe_repo>.

=item C<ERROR: Unsafe git revision 'E<lt>revE<gt>'>

Thrown when C<$rev> contains whitespace or control bytes, begins with C<->, or
contains C<..>.

=item C<ERROR: Unexpected JSON response from HF tree API for 'E<lt>repoE<gt>'>

Thrown when the tree endpoint returns a non-array JSON payload.

=item C<ERROR: HuggingFace source cannot resolve model kind 'E<lt>kindE<gt>' for 'E<lt>idE<gt>'.>

Thrown for unsupported model kinds passed to C<resolve_files>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. C<HF_TOKEN> Bearer
authentication for Hugging Face endpoints is managed by the injected
L<AI::SaveTheModels::HTTP> client.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Spec>.

=item *

CPAN modules: L<Feature::Compat::Try>, L<Moo>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::HTTP>,
L<AI::SaveTheModels::Integrity::License>, L<AI::SaveTheModels::Role::Source>,
L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

The in-memory C<_tree_cache> has no TTL; long-running callers should call
C<clear_cache> after upstream repository updates.

=item *

Non-LFS files on Hugging Face do not carry a SHA256 C<lfs.oid>, so
C<verify_hash> reports C<'UNAVAILABLE'> for them.

=item *

C<resolve_url_meta> inspects the tree API only when the URL begins with
C<https://huggingface.co/>; custom C<base_url> mirrors fall back to HTTP
C<HEAD>.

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

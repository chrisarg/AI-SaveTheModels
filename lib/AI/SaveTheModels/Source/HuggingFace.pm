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
    default => sub { 'https://huggingface.co' },
);

has _tree_cache => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

sub source_name ($self) { return 'huggingface'; }

sub clear_cache ($self) {
    %{ $self->_tree_cache } = ();
    return;
}

sub list_files_recursive ( $self, $repo, $rev = 'main' ) {
    die "ERROR: Invalid Hugging Face repo '" . sanitize_print( $repo // '' ) . "'\n"
      unless safe_repo($repo);
    $rev //= 'main';
    die "ERROR: Unsafe git revision '" . sanitize_print($rev) . "'\n"
      if $rev =~ m{[\s\x00-\x1f\x7f]} || $rev =~ /\A-/ || $rev =~ /\.\./;

    my $cache_key = "$repo\0$rev";
    return $self->_tree_cache->{$cache_key}
      if exists $self->_tree_cache->{$cache_key};

    my $url = $self->base_url . "/api/models/$repo/tree/"
      . uri_escape_path($rev) . '?recursive=true';
    my $tree = $self->http->get_json($url);
    die "ERROR: Unexpected JSON response from HF tree API for '$repo'\n"
      unless ref($tree) eq 'ARRAY';

    my @files;
    for my $entry (@$tree) {
        next unless ref($entry) eq 'HASH' && ( $entry->{type} // '' ) eq 'file';
        my $lfs = ref( $entry->{lfs} ) eq 'HASH' ? $entry->{lfs} : {};
        my $oid = lc( $lfs->{oid} // '' );
        $oid = '' unless $oid =~ /\A[0-9a-f]{64}\z/;
        my $raw_sz = $lfs->{size} // $entry->{size};
        # Security invariant (SEC-16): Normalize remote file size strictly to ASCII non-negative int.
        my $sz = ( defined($raw_sz) && !ref($raw_sz) && $raw_sz =~ /\A[0-9]+\z/ ) ? ( $raw_sz + 0 ) : undef;
        push @files, {
            path   => $entry->{path} // '',
            size   => $sz,
            sha256 => $oid,
        };
    }

    $self->_tree_cache->{$cache_key} = \@files;
    return \@files;
}

sub filter_ggufs ( $self, $entries, $model_spec, $defaults = {} ) {
    my $q_pat =
      $model_spec->quant_regex // $defaults->{quant_regex} // '(?i)\.gguf$';
    my $ex_pat =
      $model_spec->exclude_regex // $defaults->{exclude_regex} // '';

    my $q_qr  = compile_regex( 'quant_regex',   $q_pat );
    my $ex_qr = compile_regex( 'exclude_regex', $ex_pat );

    my @matched = grep { $_->{path} =~ $q_qr && $_->{path} !~ /mmproj/i } @$entries;
    @matched = grep { $_->{path} !~ $ex_qr } @matched if defined $ex_qr;
    return \@matched;
}

sub remote_url_size ( $self, $url ) {
    assert_https_url($url);
    my $res = $self->http->head($url);
    return unless $res && $res->{success};
    my $cl = $res->{headers}{'content-length'};
    $cl = $cl->[-1] if ref($cl) eq 'ARRAY';
    return ( defined $cl && !ref($cl) && $cl =~ /\A([0-9]+)\z/ ) ? ( $1 + 0 ) : undef;
}

sub resolve_url_meta ( $self, $url, $explicit_sha = '' ) {
    assert_https_url($url);
    my $sha = lc( $explicit_sha // '' );
    $sha = '' unless $sha =~ /\A[0-9a-f]{64}\z/;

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

sub _file_to_item ( $self, $id, $repo, $rev, $m_dir, $f ) {
    return {
        model_id => $id,
        source   => $self->source_name,
        repo     => $repo,
        rel_path => $f->{path},
        url      => $self->base_url . "/$repo/resolve/"
          . uri_escape_path($rev) . '/'
          . uri_escape_path( $f->{path} ),
        dest   => rel_to_local( $m_dir, $f->{path} ),
        size   => $f->{size},
        sha256 => $f->{sha256} // '',
    };
}

sub resolve_files ( $self, $model_spec, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $defaults   = $opts{defaults}   // {};
    my $id         = safe_name( $model_spec->id, 'model id' );
    my $m_dir      = File::Spec->catdir( $models_dir, $id );
    my $kind       = $model_spec->kind;
    my $rev        = $model_spec->rev // 'main';

    if ( $kind eq 'hf_snapshot' ) {
        my $repo = $model_spec->repo
          or die "ERROR: Model '$id' (hf_snapshot) requires 'repo'.\n";
        my $all = $self->list_files_recursive( $repo, $rev );
        my @items = map { $self->_file_to_item( $id, $repo, $rev, $m_dir, $_ ) } @$all;
        return {
            files        => \@items,
            model_dir    => $m_dir,
            default_file => $m_dir,
            mmproj       => '',
            aux          => {},
        };
    }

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
            [ vae    => 'ae.safetensors',    $model_spec->vae_url,    $model_spec->vae_sha256 ],
            [ clip_l => 'clip_l.safetensors', $model_spec->clip_l_url, $model_spec->clip_l_sha256 ],
            [ t5xxl  => 't5xxl-Q4_K_M.gguf', $model_spec->t5xxl_url,  $model_spec->t5xxl_sha256 ],
          )
        {
            my ( $key, $fname, $url, $exp_sha ) = @$spec;
            next unless defined $url && length $url;
            my ( $sz, $sha ) = $self->resolve_url_meta( $url, $exp_sha );
            my $dest = File::Spec->catfile( $m_dir, $fname );
            $aux{$key} = $dest;
            push @items, {
                model_id => $id,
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

    if ( $kind eq 'sd_single' || $kind eq 'direct_url' ) {
        my $url = $model_spec->model_url
          or die "ERROR: Model '$id' ($kind) requires 'model_url'.\n";
        my $fname = safe_filename( $model_spec->filename, "$kind filename" );
        my $dest  = File::Spec->catfile( $m_dir, $fname );
        my ( $sz, $sha ) = $self->resolve_url_meta( $url, $model_spec->sha256 );
        return {
            files => [
                {
                    model_id => $id,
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

sub _infer_kind_fast ( $repo, $item ) {
    return 'hf_gguf' if $repo =~ /gguf/i;
    return 'hf_gguf'
      if ref( $item->{tags} ) eq 'ARRAY'
      && grep { defined $_ && !ref($_) && lc($_) eq 'gguf' } @{ $item->{tags} };
    return 'hf_snapshot';
}

sub discover ( $self, %opts ) {
    my @authors = @{ $opts{authors}  // [] };
    my @searches = @{ $opts{searches} // [] };
    my @filters = @{ $opts{filters}  // [] };
    my $limit   = int( $opts{limit} // 50 );
    $limit = 1 if $limit < 1;
    my $sort          = $opts{sort}          // 'lastModified';
    my $include_gated = $opts{include_gated} ? 1 : 0;
    my $inspect_files = $opts{inspect_files} ? 1 : 0;
    my $tier          = $opts{tier}          // 'sweetspot';
    my $kind_default  = $opts{kind}          // 'auto';
    my $api_lic_flt   = $opts{api_license_filter} ? 1 : 0;
    my $known_repos   = $opts{known_repos}   // {};
    my $known_ids     = { %{ $opts{known_ids} // {} } };

    my $policy = $opts{license_policy} // AI::SaveTheModels::Integrity::License->new;
    my $match_qr   = compile_regex( 'match',   $opts{match}   // '' );
    my $exclude_qr = compile_regex( 'exclude', $opts{exclude} // '' );

    my @queries;
    for my $a ( @authors ? @authors : (undef) ) {
        for my $s ( @searches ? @searches : (undef) ) {
            my @qs = ( 'limit=' . $limit, 'sort=' . url_encode($sort) );
            push @qs, 'author=' . url_encode($a) if defined $a && length $a;
            push @qs, 'search=' . url_encode($s) if defined $s && length $s;
            push @qs, map { 'filter=' . url_encode($_) } @filters;
            if ( $policy->permissive_only && $api_lic_flt ) {
                push @qs,
                  map { 'filter=' . url_encode("license:$_") }
                  sort keys %{ $policy->allowed_licenses };
            }
            push @queries, $self->base_url . '/api/models?' . join( '&', @qs );
        }
    }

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
                    push @warnings, "Tree inspect failed (" . sanitize_print($repo) . "): " . sanitize_print($e);
                }
            }

            my $kind =
                ( $kind_default ne 'auto' ) ? $kind_default
              : defined($has_gguf) ? ( $has_gguf ? 'hf_gguf' : 'hf_snapshot' )
              :                      _infer_kind_fast( $repo, $item );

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

=head1 NAME

AI::SaveTheModels::Source::HuggingFace - Hugging Face Hub registry source driver

=head1 DESCRIPTION

Implements L<AI::SaveTheModels::Role::Source> for the Hugging Face Hub REST API:
memoized recursive file trees with C<lfs.oid> SHA256 extraction, GGUF/mmproj
filtering, model discovery with permissive license enforcement, and hash
verification.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

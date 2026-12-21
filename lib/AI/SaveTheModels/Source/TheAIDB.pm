package AI::SaveTheModels::Source::TheAIDB;
# ABSTRACT: theaidb.org API v1 client, hash cross-verification, and Ed25519 signed export cache

use v5.36;

# VERSION

use Moo;
use Crypt::PK::Ed25519;
use Feature::Compat::Try;
use File::Spec;
use JSON::MaybeXS qw(decode_json);
use MIME::Base64 qw(decode_base64 encode_base64);
use Path::Tiny qw(path);
use Types::Standard qw(Bool HashRef InstanceOf Maybe Str);

use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::License;
use AI::SaveTheModels::Security qw(
  assert_https_url
  assert_not_symlink
  atomic_write_raw
  compile_regex
  make_id
  rel_to_local
  safe_name
  safe_repo
  sanitize_print
  sysopen_nosymlink_ro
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
    default => sub { 'https://theaidb.org/api/v1' },
);

has public_key => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has cache_dir => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

# Security invariant (SEC-05): Refuse unsigned local verified_export.json caches by
# default unless Ed25519 signature verification succeeds or caller opts in explicitly.
has trust_unsigned_cache => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
);

has _manifest_cache => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

sub source_name ($self) { return 'theaidb'; }

sub _api_url ( $self, $endpoint, $query = {} ) {
    my $base = $self->base_url;
    $base =~ s{/+\z}{};
    my $url = "$base/$endpoint";
    my @pairs;
    for my $k ( sort keys %$query ) {
        my $v = $query->{$k};
        next unless defined $v && length $v;
        push @pairs, url_encode($k) . '=' . url_encode($v);
    }
    $url .= '?' . join( '&', @pairs ) if @pairs;
    assert_https_url($url);
    return $url;
}

sub search ( $self, %opts ) {
    my %q;
    $q{q}      = $opts{q} // $opts{search} if defined( $opts{q} // $opts{search} );
    $q{limit}  = int( $opts{limit} )       if defined $opts{limit};
    $q{offset} = int( $opts{offset} )      if defined $opts{offset};
    $q{tag}    = $opts{tag}                if defined $opts{tag};
    $q{source} = $opts{upstream}           if defined $opts{upstream};
    return $self->http->get_json( $self->_api_url( 'search', \%q ) );
}

sub list_repos ( $self, %opts ) {
    my %q;
    $q{limit}   = int( $opts{limit} )  if defined $opts{limit};
    $q{offset}  = int( $opts{offset} ) if defined $opts{offset};
    $q{author}  = $opts{author}        if defined $opts{author};
    $q{tag}     = $opts{tag}           if defined $opts{tag};
    $q{license} = $opts{license}       if defined $opts{license};
    $q{sort}    = $opts{sort}          if defined $opts{sort};
    return $self->http->get_json( $self->_api_url( 'repos', \%q ) );
}

sub get_repo ( $self, $repo_id ) {
    die "ERROR: Invalid repository slug '" . sanitize_print( $repo_id // '' ) . "'\n"
      unless safe_repo($repo_id);
    return $self->http->get_json( $self->_api_url( "repos/$repo_id" ) );
}

sub get_tags ($self) {
    return $self->http->get_json( $self->_api_url('tags') );
}

sub get_trending ( $self, %opts ) {
    my %q;
    $q{limit}  = int( $opts{limit} ) if defined $opts{limit};
    $q{period} = $opts{period}       if defined $opts{period};
    return $self->http->get_json( $self->_api_url( 'trending', \%q ) );
}

sub get_stats ($self) {
    return $self->http->get_json( $self->_api_url('stats') );
}

sub _normalize_manifest_files ( $self, $repo_id, $raw ) {
    my $rows =
        ref($raw) eq 'ARRAY' ? $raw
      : ref($raw) eq 'HASH'  ? ( $raw->{files} // $raw->{items} // $raw->{data} // [] )
      :                        [];

    my $upstream = ( ref($raw) eq 'HASH' && defined $raw->{source} ) ? lc( $raw->{source} ) : 'huggingface';
    my @files;
    for my $f (@$rows) {
        next unless ref($f) eq 'HASH';
        my $p = $f->{path} // $f->{filename} // $f->{name} // '';
        next unless length $p;
        my $sha = lc( $f->{sha256} // $f->{lfs_oid} // $f->{oid} // '' );
        $sha = '' unless $sha =~ /\A[0-9a-f]{64}\z/;
        my $url = $f->{download_url} // $f->{url};
        if ( !defined $url || !length $url ) {
            if ( $upstream eq 'modelscope' ) {
                $url = "https://modelscope.cn/models/$repo_id/resolve/master/" . uri_escape_path($p);
            }
            else {
                $url = "https://huggingface.co/$repo_id/resolve/main/" . uri_escape_path($p);
            }
        }
        # Security invariant (SEC-16): Normalize remote file size strictly to ASCII non-negative int.
        my $raw_sz = $f->{size};
        my $sz     = ( defined($raw_sz) && !ref($raw_sz) && $raw_sz =~ /\A[0-9]+\z/ ) ? ( $raw_sz + 0 ) : undef;
        push @files, {
            path   => $p,
            size   => $sz,
            sha256 => $sha,
            sha1   => lc( $f->{sha1} // '' ),
            url    => $url,
        };
    }
    return \@files;
}

sub _slurp_nosymlink ($file_path) {
    my $fh = sysopen_nosymlink_ro($file_path);
    local $/;
    my $raw = <$fh>;
    close $fh;
    return $raw;
}

sub fetch_file_manifest ( $self, $repo_id ) {
    die "ERROR: Invalid repository slug '" . sanitize_print( $repo_id // '' ) . "'\n"
      unless safe_repo($repo_id);

    my $key = lc($repo_id);
    return $self->_manifest_cache->{$key}
      if exists $self->_manifest_cache->{$key};

    # 1. Check verified local offline export cache if available
    # Security invariant (SEC-05): Refuse symlink cache_dir and require a valid Ed25519
    # .sig verification (unless trust_unsigned_cache is explicitly enabled) before trusting cache.
    if ( defined $self->cache_dir && !-l $self->cache_dir && -d $self->cache_dir ) {
        my $cache_file = path( $self->cache_dir )->child('verified_export.json');
        my $sig_file   = path( $self->cache_dir )->child('verified_export.json.sig');
        if ( $cache_file->is_file && !-l "$cache_file" ) {
            my $raw_export = eval { _slurp_nosymlink("$cache_file") };
            my $cache_ok   = 0;
            if ( defined $raw_export && length $raw_export ) {
                if ( defined( $self->public_key ) && length( $self->public_key ) ) {
                    if ( $sig_file->is_file && !-l "$sig_file" ) {
                        my $raw_sig = eval { _slurp_nosymlink("$sig_file") };
                        $cache_ok =
                          ( defined $raw_sig && eval { $self->verify_signed_export( $raw_export, $raw_sig ) } )
                          ? 1
                          : 0;
                    }
                }
                elsif ( $self->trust_unsigned_cache ) {
                    $cache_ok = 1;
                }
            }
            if ($cache_ok) {
                my $cached = eval { decode_json($raw_export) };
                if ( ref($cached) eq 'HASH' && ref( $cached->{repos} ) eq 'HASH' ) {
                    my $entry = $cached->{repos}{$repo_id} // $cached->{repos}{$key};
                    if ( ref($entry) eq 'HASH' && ref( $entry->{files} ) eq 'ARRAY' ) {
                        my $norm = $self->_normalize_manifest_files( $repo_id, $entry );
                        $self->_manifest_cache->{$key} = $norm;
                        return $norm;
                    }
                }
            }
        }
    }

    # 2. Query live API: try /repos/<org>/<name>/file-list.json then fallback to /repos/<org>/<name>
    my $raw;
    try {
        $raw = $self->http->get_json( $self->_api_url("repos/$repo_id/file-list.json") );
    }
    catch ($e) {
        $raw = $self->get_repo($repo_id);
    }

    my $norm = $self->_normalize_manifest_files( $repo_id, $raw );
    $self->_manifest_cache->{$key} = $norm;
    return $norm;
}

sub _load_ed25519_pubkey ( $self, $key_input ) {
    die "ERROR: No Ed25519 public key configured for theaidb.org verification.\n"
      unless defined $key_input && length $key_input;

    my $pk = Crypt::PK::Ed25519->new;
    if ( $key_input =~ /-----BEGIN / ) {
        my $pem = $key_input;
        $pk->import_key( \$pem );
        return $pk;
    }

    my $clean = $key_input;
    $clean =~ s/\s+//g;

    if ( length($key_input) == 32 && $key_input =~ /[^\x20-\x7e]/ ) {
        $pk->import_key_raw( $key_input, 'public' );
        return $pk;
    }
    if ( $clean =~ /\A[0-9a-fA-F]{64}\z/ ) {
        $pk->import_key_raw( pack( 'H*', $clean ), 'public' );
        return $pk;
    }

    my $raw = decode_base64($clean);
    die "ERROR: Invalid Ed25519 public key length (" . length($raw) . " bytes; expected 32).\n"
      unless length($raw) == 32;
    $pk->import_key_raw( $raw, 'public' );
    return $pk;
}

sub _decode_signature ($sig_input) {
    die "ERROR: Empty Ed25519 signature.\n"
      unless defined $sig_input && length $sig_input;

    return $sig_input if length($sig_input) == 64 && $sig_input =~ /[^\x20-\x7e]/;

    my $clean = $sig_input;
    $clean =~ s/\s+//g;

    return pack( 'H*', $clean ) if $clean =~ /\A[0-9a-fA-F]{128}\z/;

    my $raw = decode_base64($clean);
    die "ERROR: Invalid Ed25519 signature length (" . length($raw) . " bytes; expected 64).\n"
      unless length($raw) == 64;
    return $raw;
}

sub verify_signed_export ( $self, $payload_bytes, $signature, $pubkey = undef ) {
    my $key = $pubkey // $self->public_key;
    my $pk  = $self->_load_ed25519_pubkey($key);
    my $sig = _decode_signature($signature);
    return $pk->verify_message( $sig, $payload_bytes ) ? 1 : 0;
}

sub ingest_signed_export ( $self, %opts ) {
    my $payload   = $opts{payload};
    my $signature = $opts{signature};

    if ( !defined $payload ) {
        my $export_url = $opts{export_url} // $self->_api_url('exports/catalog.json');
        my $sig_url    = $opts{sig_url}    // "$export_url.sig";
        my $res        = $self->http->get($export_url);
        die "ERROR: Failed to fetch theaidb.org export ($res->{status}).\n"
          unless $res->{success};
        $payload = $res->{content};

        if ( !defined $signature ) {
            my $sres = $self->http->get($sig_url);
            die "ERROR: Failed to fetch theaidb.org export signature ($sres->{status}).\n"
              unless $sres->{success};
            $signature = $sres->{content};
        }
    }

    my $ok = $self->verify_signed_export( $payload, $signature, $opts{public_key} );
    die "ERROR: Ed25519 signature verification FAILED for theaidb.org export!\n"
      unless $ok;

    my $decoded = decode_json($payload);
    die "ERROR: Verified theaidb.org export is not a JSON object.\n"
      unless ref($decoded) eq 'HASH';

    my $cdir = $opts{cache_dir} // $self->cache_dir;
    if ( defined $cdir && length $cdir ) {
        # Security invariant (SEC-05): Refuse symlink cache_dir and persist detached
        # Ed25519 signature alongside verified_export.json with mode 0600.
        assert_not_symlink($cdir);
        my $dest     = File::Spec->catfile( $cdir, 'verified_export.json' );
        my $sig_dest = File::Spec->catfile( $cdir, 'verified_export.json.sig' );
        my $sig_b64  = encode_base64( _decode_signature($signature), '' ) . "\n";
        atomic_write_raw( $dest,     $payload, mode => oct('0600') );
        atomic_write_raw( $sig_dest, $sig_b64, mode => oct('0600') );
    }

    return $decoded;
}

sub resolve_files ( $self, $model_spec, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $defaults   = $opts{defaults}   // {};
    my $id         = safe_name( $model_spec->id, 'model id' );
    my $m_dir      = File::Spec->catdir( $models_dir, $id );
    my $repo       = $model_spec->repo
      or die "ERROR: Model '$id' (theaidb) requires 'repo'.\n";

    my $all  = $self->fetch_file_manifest($repo);
    my $kind = $model_spec->kind;

    my @selected;
    if ( $kind eq 'hf_gguf' || $kind eq 'sd_flux' ) {
        my $q_qr = compile_regex( 'quant_regex',
            $model_spec->quant_regex // $defaults->{quant_regex} // '(?i)\.gguf$' );
        my $ex_qr = compile_regex( 'exclude_regex',
            $model_spec->exclude_regex // $defaults->{exclude_regex} // '' );
        my $mm_qr = compile_regex( 'mmproj', $model_spec->mmproj // '' );

        for my $f (@$all) {
            my $is_q =
              $f->{path} =~ $q_qr
              && $f->{path} !~ /mmproj/i
              && ( !defined($ex_qr) || $f->{path} !~ $ex_qr );
            my $is_mm = defined($mm_qr) && $f->{path} =~ $mm_qr;
            push @selected, $f if $is_q || $is_mm;
        }
    }
    else {
        @selected = @$all;
    }

    my $def_qr       = compile_regex( 'default_quant', $model_spec->default_quant // '' );
    my $default_file = '';
    my $mmproj_dest  = '';
    my @items;

    for my $f (@selected) {
        assert_https_url( $f->{url} );
        my $dest = rel_to_local( $m_dir, $f->{path} );
        push @items, {
            model_id => $id,
            source   => $self->source_name,
            repo     => $repo,
            rel_path => $f->{path},
            url      => $f->{url},
            dest     => $dest,
            size     => $f->{size},
            sha256   => $f->{sha256} // '',
        };
        if ( $f->{path} =~ /mmproj/i ) {
            $mmproj_dest ||= $dest;
        }
        elsif ( !$default_file && defined($def_qr) && $f->{path} =~ $def_qr ) {
            $default_file = $dest;
        }
    }
    $default_file ||= ( $kind eq 'hf_snapshot' ? $m_dir : ( $items[0]{dest} // '' ) );

    return {
        files        => \@items,
        model_dir    => $m_dir,
        default_file => $default_file,
        mmproj       => $mmproj_dest,
        aux          => {},
    };
}

sub discover ( $self, %opts ) {
    my @searches    = @{ $opts{searches} // [] };
    my @authors     = @{ $opts{authors}  // [] };
    my @filters     = @{ $opts{filters}  // [] };
    my $limit       = int( $opts{limit} // 50 );
    $limit = 1 if $limit < 1;
    my $tier         = $opts{tier}         // 'sweetspot';
    my $kind_default = $opts{kind}         // 'auto';
    my $known_repos  = $opts{known_repos}  // {};
    my $known_ids    = { %{ $opts{known_ids} // {} } };
    my $policy       = $opts{license_policy} // AI::SaveTheModels::Integrity::License->new;
    my $match_qr     = compile_regex( 'match',   $opts{match}   // '' );
    my $exclude_qr   = compile_regex( 'exclude', $opts{exclude} // '' );

    my ( @raw_rows, @warnings );
    if (@searches) {
        for my $term (@searches) {
            try {
                my $res = $self->search( q => $term, limit => $limit, tag => $filters[0] );
                my $rows = ref($res) eq 'ARRAY' ? $res : ( $res->{results} // $res->{repos} // $res->{data} // [] );
                push @raw_rows, @$rows if ref($rows) eq 'ARRAY';
            }
            catch ($e) {
                chomp $e;
                push @warnings, "theaidb search '" . sanitize_print($term) . "' failed: " . sanitize_print($e);
            }
        }
    }
    elsif (@authors) {
        for my $author (@authors) {
            try {
                my $res = $self->list_repos( author => $author, limit => $limit, tag => $filters[0] );
                my $rows = ref($res) eq 'ARRAY' ? $res : ( $res->{repos} // $res->{results} // $res->{data} // [] );
                push @raw_rows, @$rows if ref($rows) eq 'ARRAY';
            }
            catch ($e) {
                chomp $e;
                push @warnings, "theaidb author '" . sanitize_print($author) . "' failed: " . sanitize_print($e);
            }
        }
    }
    elsif ( $opts{trending} ) {
        try {
            my $res  = $self->get_trending( limit => $limit );
            my $rows = ref($res) eq 'ARRAY' ? $res : ( $res->{repos} // $res->{results} // $res->{data} // [] );
            push @raw_rows, @$rows if ref($rows) eq 'ARRAY';
        }
        catch ($e) {
            chomp $e;
            push @warnings, "theaidb trending failed: " . sanitize_print($e);
        }
    }
    else {
        try {
            my $res  = $self->list_repos( limit => $limit, tag => $filters[0] );
            my $rows = ref($res) eq 'ARRAY' ? $res : ( $res->{repos} // $res->{results} // $res->{data} // [] );
            push @raw_rows, @$rows if ref($rows) eq 'ARRAY';
        }
        catch ($e) {
            chomp $e;
            push @warnings, "theaidb repos failed: " . sanitize_print($e);
        }
    }

    my ( %seen, @candidates );
    my %stats = map { $_ => 0 } qw(known gated license regex candidates total_bytes);

    for my $item (@raw_rows) {
        next unless ref($item) eq 'HASH';
        my $repo = $item->{repo_id} // $item->{id} // $item->{slug} // '';
        next unless safe_repo($repo);
        my $lc_repo = lc($repo);

        if ( $known_repos->{$lc_repo} ) {
            $stats{known}++ unless $seen{$lc_repo};
            next;
        }
        next if $seen{$lc_repo}++;

        if ( !$opts{include_gated} && $item->{gated} ) {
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

        my $is_gguf = $repo =~ /gguf/i
          || ( ref( $item->{tags} ) eq 'ARRAY' && grep { lc($_) eq 'gguf' } @{ $item->{tags} } );
        my $kind =
          ( $kind_default ne 'auto' ) ? $kind_default : ( $is_gguf ? 'hf_gguf' : 'hf_snapshot' );

        my $base_id = make_id($repo);
        my $id      = $base_id;
        my $suffix  = 2;
        $id = "$base_id-" . $suffix++ while $known_ids->{$id};
        $known_ids->{$id} = 1;

        my $fc_raw = $item->{file_count};
        my $tb_raw = $item->{total_bytes} // $item->{size_bytes};
        my %entry  = (
            id            => $id,
            tier          => $tier,
            kind          => $kind,
            source        => 'theaidb',
            repo          => $repo,
            license       => $lic,
            last_modified => sanitize_print( $item->{updated_at} // $item->{lastModified} // 'unknown' ),
            file_count    => ( defined($fc_raw) && !ref($fc_raw) && $fc_raw =~ /\A[0-9]+\z/ ) ? ( $fc_raw + 0 ) : 0,
            total_bytes   => ( defined($tb_raw) && !ref($tb_raw) && $tb_raw =~ /\A[0-9]+\z/ ) ? ( $tb_raw + 0 ) : 0,
        );
        if ( $kind eq 'hf_gguf' ) {
            $entry{default_quant} = '(?i)(?:UD-Q4_K_XL|Q4_K_M).*\.gguf$';
            $entry{flags}         = '-ngl 99 -fa on';
        }

        push @candidates, \%entry;
        $stats{candidates}++;
        $stats{total_bytes} += $entry{total_bytes};
    }

    return {
        candidates => \@candidates,
        stats      => \%stats,
        warnings   => \@warnings,
        queries    => [],
    };
}

sub verify_hash ( $self, $repo, $rel_path, $expected_sha256, %opts ) {
    my $files;
    try {
        $files = $self->fetch_file_manifest($repo);
    }
    catch ($e) {
        return {
            status => 'UNAVAILABLE',
            source => $self->source_name,
            remote => '',
            error  => sanitize_print($e),
        };
    }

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

AI::SaveTheModels::Source::TheAIDB - theaidb.org API v1 client and Ed25519 signed export verifier

=head1 DESCRIPTION

Integrates L<https://theaidb.org> (C</api/v1/search>, C</repos>, C</tags>,
C</trending>, C</stats>, and repository file manifests) for open-weight model
discovery, independent SHA256 hash cross-verification, and L<Crypt::PK::Ed25519>
cryptographic verification of signed catalog exports.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

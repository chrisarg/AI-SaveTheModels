package AI::SaveTheModels::Source::TheAIDB;
# ABSTRACT: theaidb.org API v1 client, hash cross-verification, and Ed25519 signed export cache

use v5.36;

# VERSION

use Moo;
use Crypt::PK::Ed25519;
use Feature::Compat::Try;
use File::Spec;
use JSON::MaybeXS   qw(decode_json);
use MIME::Base64    qw(decode_base64 encode_base64);
use Path::Tiny      qw(path);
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
    default => sub {'https://theaidb.org/api/v1'},
);

has public_key => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

has cache_dir => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub {undef},
);

# Security invariant (SEC-05): Refuse unsigned local verified_export.json caches by
# default unless Ed25519 signature verification succeeds or caller opts in explicitly.
has trust_unsigned_cache => (
    is      => 'ro',
    isa     => Bool,
    default => sub {0},
);

has _manifest_cache => (
    is      => 'ro',
    isa     => HashRef,
    default => sub { {} },
);

=for security
Offline catalog exports cached in `cache_dir` (`verified_export.json`) are
fail-closed (`SEC-05`): `cache_dir` and both cache files are checked against
symlinks and read via `O_NOFOLLOW` (`sysopen_nosymlink_ro`). Cached data is
trusted only when `public_key` is configured and Ed25519 signature verification
against the adjacent `verified_export.json.sig` file succeeds, or when the
caller explicitly sets `trust_unsigned_cache => 1`. `ingest_signed_export`
verifies the Ed25519 signature before decoding JSON and writes both
`verified_export.json` and `verified_export.json.sig` atomically with mode
`0600`. Public keys and signatures accept raw bytes, hex, or Base64 (plus PEM
for keys); remote file sizes normalize strictly to non-negative ASCII integers
(`SEC-16`), and error/warning strings pass through `sanitize_print`.

=cut

# Role::Source identifier accessor.
sub source_name ($self) { return 'theaidb'; }

#-----------------------------------------------------------------------------
# Purpose : Construct an HTTPS-validated theaidb.org API v1 endpoint URL with
#           sorted, URL-encoded query parameters.
# Args    : $self     - AI::SaveTheModels::Source::TheAIDB instance.
#           $endpoint - Relative API path segment (e.g. 'search', 'repos').
#           $query    - Optional HashRef of query parameters (default {}).
# Returns : Validated HTTPS URL string.
# Throws  : Dies via assert_https_url if the resulting URL is not HTTPS.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Search theaidb.org repositories via /api/v1/search.
# Args    : $self - AI::SaveTheModels::Source::TheAIDB instance.
#           %opts - Optional named params: q/search, limit, offset, tag, upstream.
# Returns : Decoded JSON payload from get_json().
# Throws  : Propagates HTTP/JSON errors from HTTP::get_json().
#-----------------------------------------------------------------------------
sub search ( $self, %opts ) {
    my %q;
    $q{q}      = $opts{q} // $opts{search} if defined( $opts{q} // $opts{search} );
    $q{limit}  = int( $opts{limit} )       if defined $opts{limit};
    $q{offset} = int( $opts{offset} )      if defined $opts{offset};
    $q{tag}    = $opts{tag}                if defined $opts{tag};
    $q{source} = $opts{upstream}           if defined $opts{upstream};
    return $self->http->get_json( $self->_api_url( 'search', \%q ) );
}

#-----------------------------------------------------------------------------
# Purpose : List repositories via /api/v1/repos.
# Args    : $self - AI::SaveTheModels::Source::TheAIDB instance.
#           %opts - Optional named params: limit, offset, author, tag, license, sort.
# Returns : Decoded JSON payload from get_json().
# Throws  : Propagates HTTP/JSON errors from HTTP::get_json().
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Fetch metadata for a single repository via /api/v1/repos/<slug>.
# Args    : $self    - AI::SaveTheModels::Source::TheAIDB instance.
#           $repo_id - Repository slug (validated by safe_repo).
# Returns : Decoded JSON payload from get_json().
# Throws  : Dies on invalid repo slug or HTTP/JSON errors.
#-----------------------------------------------------------------------------
sub get_repo ( $self, $repo_id ) {
    die "ERROR: Invalid repository slug '" . sanitize_print( $repo_id // '' ) . "'\n"
      unless safe_repo($repo_id);
    return $self->http->get_json( $self->_api_url("repos/$repo_id") );
}

#-----------------------------------------------------------------------------
# Purpose : Fetch available repository tags via /api/v1/tags.
# Args    : $self - AI::SaveTheModels::Source::TheAIDB instance.
# Returns : Decoded JSON payload from get_json().
# Throws  : Propagates HTTP/JSON errors from HTTP::get_json().
#-----------------------------------------------------------------------------
sub get_tags ($self) {
    return $self->http->get_json( $self->_api_url('tags') );
}

#-----------------------------------------------------------------------------
# Purpose : Fetch trending repositories via /api/v1/trending.
# Args    : $self - AI::SaveTheModels::Source::TheAIDB instance.
#           %opts - Optional named params: limit, period.
# Returns : Decoded JSON payload from get_json().
# Throws  : Propagates HTTP/JSON errors from HTTP::get_json().
#-----------------------------------------------------------------------------
sub get_trending ( $self, %opts ) {
    my %q;
    $q{limit}  = int( $opts{limit} ) if defined $opts{limit};
    $q{period} = $opts{period}       if defined $opts{period};
    return $self->http->get_json( $self->_api_url( 'trending', \%q ) );
}

#-----------------------------------------------------------------------------
# Purpose : Fetch aggregate registry statistics via /api/v1/stats.
# Args    : $self - AI::SaveTheModels::Source::TheAIDB instance.
# Returns : Decoded JSON payload from get_json().
# Throws  : Propagates HTTP/JSON errors from HTTP::get_json().
#-----------------------------------------------------------------------------
sub get_stats ($self) {
    return $self->http->get_json( $self->_api_url('stats') );
}

#-----------------------------------------------------------------------------
# Purpose : Normalize heterogeneous manifest JSON shapes (array or hash wrapper)
#           into canonical file entries with fallback upstream resolve URLs.
# Args    : $self    - AI::SaveTheModels::Source::TheAIDB instance.
#           $repo_id - Repository slug.
#           $raw     - Decoded JSON array or hash from cache or API.
# Returns : ArrayRef of HashRefs { path, size, sha256, sha1, url }.
# Throws  : Nothing directly.
#-----------------------------------------------------------------------------
sub _normalize_manifest_files ( $self, $repo_id, $raw ) {
    my $rows
      = ref($raw) eq 'ARRAY' ? $raw
      : ref($raw) eq 'HASH'  ? ( $raw->{files} // $raw->{items} // $raw->{data} // [] )
      :                        [];

    my $upstream
      = ( ref($raw) eq 'HASH' && defined $raw->{source} ) ? lc( $raw->{source} ) : 'huggingface';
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
                $url
                  = "https://modelscope.cn/models/$repo_id/resolve/master/" . uri_escape_path($p);
            }
            else {
                $url = "https://huggingface.co/$repo_id/resolve/main/" . uri_escape_path($p);
            }
        }
       # Security invariant (SEC-16): Normalize remote file size strictly to ASCII non-negative int.
        my $raw_sz = $f->{size};
        my $sz
          = ( defined($raw_sz) && !ref($raw_sz) && $raw_sz =~ /\A[0-9]+\z/ )
          ? ( $raw_sz + 0 )
          : undef;
        push @files,
          { path   => $p,
            size   => $sz,
            sha256 => $sha,
            sha1   => lc( $f->{sha1} // '' ),
            url    => $url,
          };
    }
    return \@files;
}

#-----------------------------------------------------------------------------
# Purpose : Read an entire local file atomically without following symlinks.
# Args    : $file_path - Local filesystem path.
# Returns : Raw byte scalar containing file contents.
# Throws  : Dies via sysopen_nosymlink_ro if the path is missing or a symlink.
#-----------------------------------------------------------------------------
sub _slurp_nosymlink ($file_path) {
    my $fh = sysopen_nosymlink_ro($file_path);
    local $/;    # Slurp whole file in one read
    my $raw = <$fh>;
    close $fh;
    return $raw;
}

#-----------------------------------------------------------------------------
# Purpose : Retrieve and memoize the normalized file manifest for a repository,
#           checking the Ed25519-verified offline export cache before the API.
# Args    : $self    - AI::SaveTheModels::Source::TheAIDB instance.
#           $repo_id - Repository slug (validated by safe_repo).
# Returns : ArrayRef of normalized file entry HashRefs.
# Throws  : Dies on invalid repo slug or live API failure when cache is absent
#           or untrusted.
#-----------------------------------------------------------------------------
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
                        $cache_ok
                          = ( defined $raw_sig
                              && eval { $self->verify_signed_export( $raw_export, $raw_sig ) } )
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

#-----------------------------------------------------------------------------
# Purpose : Parse an Ed25519 public key from PEM, 32-byte raw binary, 64-char
#           hex, or Base64 encoding into a Crypt::PK::Ed25519 object.
# Args    : $self      - AI::SaveTheModels::Source::TheAIDB instance.
#           $key_input - Key material scalar.
# Returns : Crypt::PK::Ed25519 public key object.
# Throws  : Dies when missing or invalid length/format.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Decode a 64-byte Ed25519 signature from raw binary, 128-char hex,
#           or Base64 encoding.
# Args    : $sig_input - Signature material scalar.
# Returns : Raw 64-byte binary signature string.
# Throws  : Dies on empty or wrong-length signature.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Verify an Ed25519 detached signature over raw export bytes.
# Args    : $self          - AI::SaveTheModels::Source::TheAIDB instance.
#           $payload_bytes - Exact serialized export payload bytes.
#           $signature     - Signature in raw, hex, or Base64 form.
#           $pubkey        - Optional public key override (default $self->public_key).
# Returns : 1 if valid, 0 if verification fails.
# Throws  : Dies on missing/malformed public key or signature.
#-----------------------------------------------------------------------------
sub verify_signed_export ( $self, $payload_bytes, $signature, $pubkey = undef ) {
    my $key = $pubkey // $self->public_key;
    my $pk  = $self->_load_ed25519_pubkey($key);
    my $sig = _decode_signature($signature);
    return $pk->verify_message( $sig, $payload_bytes ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Fetch (or accept inline) a signed theaidb.org catalog export,
#           verify its Ed25519 signature before decoding JSON, and optionally
#           persist both payload and detached `.sig` with mode 0600.
# Args    : $self - AI::SaveTheModels::Source::TheAIDB instance.
#           %opts - Optional named params: payload, signature, export_url,
#                   sig_url, public_key, cache_dir.
# Returns : Decoded JSON object HashRef.
# Throws  : Dies on HTTP failure, failed Ed25519 verification, non-object JSON,
#           symlink cache_dir, or atomic write error.
#-----------------------------------------------------------------------------
sub ingest_signed_export ( $self, %opts ) {
    my $payload   = $opts{payload};
    my $signature = $opts{signature};

    # Phase 1: Download export payload and detached signature when not provided inline.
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

    # Phase 2: Verify Ed25519 signature strictly before parsing untrusted JSON.
    my $ok = $self->verify_signed_export( $payload, $signature, $opts{public_key} );
    die "ERROR: Ed25519 signature verification FAILED for theaidb.org export!\n"
      unless $ok;

    my $decoded = decode_json($payload);
    die "ERROR: Verified theaidb.org export is not a JSON object.\n"
      unless ref($decoded) eq 'HASH';

    # Phase 3: Persist verified payload and Base64-encoded .sig atomically (0600).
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

#-----------------------------------------------------------------------------
# Purpose : Resolve a theaidb-backed model spec into download items with HTTPS
#           checks and root-contained local destination paths.
# Args    : $self       - AI::SaveTheModels::Source::TheAIDB instance.
#           $model_spec - Model specification object.
#           %opts       - Optional named params: models_dir (default '.'),
#                         defaults (default {}).
# Returns : HashRef with keys files, model_dir, default_file, mmproj, and aux.
# Throws  : Dies on missing repo, invalid id/paths, non-HTTPS URLs, regex
#           errors, or manifest fetch failures.
#-----------------------------------------------------------------------------
sub resolve_files ( $self, $model_spec, %opts ) {
    my $models_dir = $opts{models_dir} // '.';
    my $defaults   = $opts{defaults}   // {};
    my $id         = safe_name( $model_spec->id, 'model id' );
    my $m_dir      = File::Spec->catdir( $models_dir, $id );
    my $repo       = $model_spec->repo
      or die "ERROR: Model '$id' (theaidb) requires 'repo'.\n";

    # Phase 1: Fetch manifest and select matching quant/mmproj entries.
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
            my $is_q
              = $f->{path}  =~ $q_qr
              && $f->{path} !~ /mmproj/i
              && ( !defined($ex_qr) || $f->{path} !~ $ex_qr );
            my $is_mm = defined($mm_qr) && $f->{path} =~ $mm_qr;
            push @selected, $f if $is_q || $is_mm;
        }
    }
    else {
        @selected = @$all;
    }

    # Phase 2: Build download items while enforcing HTTPS URLs and root containment.
    my $def_qr       = compile_regex( 'default_quant', $model_spec->default_quant // '' );
    my $default_file = '';
    my $mmproj_dest  = '';
    my @items;

    for my $f (@selected) {
        assert_https_url( $f->{url} );
        my $dest = rel_to_local( $m_dir, $f->{path} );
        push @items,
          { model_id => $id,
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

#-----------------------------------------------------------------------------
# Purpose : Discover candidate repositories from theaidb.org via search,
#           author listing, trending, or default repository listing.
# Args    : $self - AI::SaveTheModels::Source::TheAIDB instance.
#           %opts - Optional named params (searches, authors, filters, limit,
#                   trending, tier, kind, include_gated, known_repos,
#                   known_ids, license_policy, match, exclude).
# Returns : HashRef with keys candidates, stats, warnings, and queries.
# Throws  : Dies via compile_regex on invalid match/exclude regexes; API
#           failures are captured and sanitized in warnings.
#-----------------------------------------------------------------------------
sub discover ( $self, %opts ) {
    my @searches = @{ $opts{searches} // [] };
    my @authors  = @{ $opts{authors}  // [] };
    my @filters  = @{ $opts{filters}  // [] };
    my $limit    = int( $opts{limit}  // 50 );
    $limit = 1 if $limit < 1;
    my $tier         = $opts{tier}        // 'sweetspot';
    my $kind_default = $opts{kind}        // 'auto';
    my $known_repos  = $opts{known_repos} // {};
    my $known_ids    = { %{ $opts{known_ids} // {} } };
    my $policy       = $opts{license_policy} // AI::SaveTheModels::Integrity::License->new;
    my $match_qr     = compile_regex( 'match',   $opts{match}   // '' );
    my $exclude_qr   = compile_regex( 'exclude', $opts{exclude} // '' );

    # Phase 1: Query the highest-priority discovery mode available.
    my ( @raw_rows, @warnings );
    if (@searches) {
        for my $term (@searches) {
            try {
                my $res = $self->search( q => $term, limit => $limit, tag => $filters[0] );
                my $rows
                  = ref($res) eq 'ARRAY'
                  ? $res
                  : ( $res->{results} // $res->{repos} // $res->{data} // [] );
                push @raw_rows, @$rows if ref($rows) eq 'ARRAY';
            }
            catch ($e) {
                chomp $e;
                push @warnings,
                  "theaidb search '" . sanitize_print($term) . "' failed: " . sanitize_print($e);
            }
        }
    }
    elsif (@authors) {
        for my $author (@authors) {
            try {
                my $res
                  = $self->list_repos( author => $author, limit => $limit, tag => $filters[0] );
                my $rows
                  = ref($res) eq 'ARRAY'
                  ? $res
                  : ( $res->{repos} // $res->{results} // $res->{data} // [] );
                push @raw_rows, @$rows if ref($rows) eq 'ARRAY';
            }
            catch ($e) {
                chomp $e;
                push @warnings,
                  "theaidb author '" . sanitize_print($author) . "' failed: " . sanitize_print($e);
            }
        }
    }
    elsif ( $opts{trending} ) {
        try {
            my $res = $self->get_trending( limit => $limit );
            my $rows
              = ref($res) eq 'ARRAY'
              ? $res
              : ( $res->{repos} // $res->{results} // $res->{data} // [] );
            push @raw_rows, @$rows if ref($rows) eq 'ARRAY';
        }
        catch ($e) {
            chomp $e;
            push @warnings, "theaidb trending failed: " . sanitize_print($e);
        }
    }
    else {
        try {
            my $res = $self->list_repos( limit => $limit, tag => $filters[0] );
            my $rows
              = ref($res) eq 'ARRAY'
              ? $res
              : ( $res->{repos} // $res->{results} // $res->{data} // [] );
            push @raw_rows, @$rows if ref($rows) eq 'ARRAY';
        }
        catch ($e) {
            chomp $e;
            push @warnings, "theaidb repos failed: " . sanitize_print($e);
        }
    }

    # Phase 2: Deduplicate, enforce gating/license/regex filters, and normalize sizes.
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
        my $kind
          = ( $kind_default ne 'auto' ) ? $kind_default : ( $is_gguf ? 'hf_gguf' : 'hf_snapshot' );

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
            last_modified =>
              sanitize_print( $item->{updated_at} // $item->{lastModified} // 'unknown' ),
            file_count => ( defined($fc_raw) && !ref($fc_raw) && $fc_raw =~ /\A[0-9]+\z/ )
            ? ( $fc_raw + 0 )
            : 0,
            total_bytes => ( defined($tb_raw) && !ref($tb_raw) && $tb_raw =~ /\A[0-9]+\z/ )
            ? ( $tb_raw + 0 )
            : 0,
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

#-----------------------------------------------------------------------------
# Purpose : Cross-verify a file's SHA256 digest against theaidb.org manifest
#           metadata (returning UNAVAILABLE on fetch failure or missing hash).
# Args    : $self            - AI::SaveTheModels::Source::TheAIDB instance.
#           $repo            - Repository slug.
#           $rel_path        - Repository-relative file path.
#           $expected_sha256 - Expected 64-hex SHA256 digest.
#           %opts            - Unused optional named params.
# Returns : HashRef with status ('MATCH', 'MISMATCH', or 'UNAVAILABLE'),
#           source, remote, and optional error/expected/size keys.
# Throws  : Captures fetch_file_manifest() exceptions into UNAVAILABLE error.
#-----------------------------------------------------------------------------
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

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Source::TheAIDB - theaidb.org API v1 client, hash cross-verification, and Ed25519 signed export cache

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Source::TheAIDB> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Source::TheAIDB;

    my $db = AI::SaveTheModels::Source::TheAIDB->new(
        public_key => $ed25519_pubkey_b64,
        cache_dir  => '/var/cache/stm/theaidb',
    );

    my $export = $db->ingest_signed_export;
    my $check  = $db->verify_hash( 'org/repo', 'model-Q4_K_M.gguf', $sha256 );
    my $found  = $db->discover( searches => ['qwen'], limit => 20 );

=head1 DESCRIPTION

C<AI::SaveTheModels::Source::TheAIDB> integrates L<https://theaidb.org> API v1
endpoints (C</search>, C</repos>, C</tags>, C</trending>, C</stats>, and
repository file manifests) to provide open-weight model discovery, independent
SHA256 cross-verification, and L<Crypt::PK::Ed25519>-verified offline catalog
caching.

Offline C<verified_export.json> caches are never trusted by default unless
Ed25519 signature verification against the adjacent
C<verified_export.json.sig> succeeds with C<public_key> (or
C<< trust_unsigned_cache => 1 >> is explicitly enabled).

=head1 ATTRIBUTES

=over 4

=item C<http>

Read-only L<AI::SaveTheModels::HTTP> client used for API and export requests.
Defaults to a new C<AI::SaveTheModels::HTTP> instance.

=item C<base_url>

Read-only API base URL. Defaults to C<'https://theaidb.org/api/v1'>.

=item C<public_key>

Read-only optional Ed25519 public key (PEM, raw 32 bytes, 64-hex, or Base64)
used to verify signed exports and offline cache files. Defaults to C<undef>.

=item C<cache_dir>

Read-only optional directory storing C<verified_export.json> and
C<verified_export.json.sig>. Must not be a symlink. Defaults to C<undef>.

=item C<trust_unsigned_cache>

Read-only boolean (default C<0>). When false, local C<verified_export.json>
caches without a valid C<public_key> and passing C<.sig> verification are
ignored and the live API is queried instead.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $db->source_name >>

Returns C<'theaidb'>.

=item C<< $db->search( %opts ) >>

Queries C</search> with optional C<q>/C<search>, C<limit>, C<offset>, C<tag>,
and C<upstream>.

=item C<< $db->list_repos( %opts ) >>

Queries C</repos> with optional C<limit>, C<offset>, C<author>, C<tag>,
C<license>, and C<sort>.

=item C<< $db->get_repo( $repo_id ) >>

Queries C</repos/E<lt>repo_idE<gt>> after validating C<$repo_id> with
C<safe_repo>.

=item C<< $db->get_tags >>

Queries C</tags>.

=item C<< $db->get_trending( %opts ) >>

Queries C</trending> with optional C<limit> and C<period>.

=item C<< $db->get_stats >>

Queries C</stats>.

=item C<< $db->fetch_file_manifest( $repo_id ) >>

Returns the memoized normalized file list for C<$repo_id>, preferring a
verified local C<verified_export.json> cache before querying
C</repos/E<lt>repo_idE<gt>/file-list.json> (with fallback to C<get_repo>).

=item C<< $db->verify_signed_export( $payload_bytes, $signature, $pubkey = undef ) >>

Verifies an Ed25519 signature over C<$payload_bytes> using C<$pubkey> (or
C<< $self->public_key >>). Returns C<1> on valid signature, C<0> otherwise.

=item C<< $db->ingest_signed_export( %opts ) >>

Fetches (or uses supplied C<payload>/C<signature>), verifies the Ed25519
signature prior to decoding JSON, and when C<cache_dir> is set atomically
writes both C<verified_export.json> and Base64-encoded
C<verified_export.json.sig> with mode C<0600>.

=item C<< $db->resolve_files( $model_spec, %opts ) >>

Resolves files from C<fetch_file_manifest> into download items, validating
every URL with C<assert_https_url> and every path with C<rel_to_local>.

=item C<< $db->discover( %opts ) >>

Queries C<search>, C<list_repos(author =E<gt> ...)>, C<get_trending>, or
C<list_repos> (in that precedence order), filters results, and returns a
hashref with C<candidates>, C<stats>, C<warnings>, and C<queries>.

=item C<< $db->verify_hash( $repo, $rel_path, $expected_sha256, %opts ) >>

Checks C<$expected_sha256> against the manifest SHA256 for C<$rel_path>,
returning C<status> of C<'MATCH'>, C<'MISMATCH'>, or C<'UNAVAILABLE'>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Invalid repository slug 'E<lt>repoE<gt>'>

Thrown when C<$repo_id> fails L<AI::SaveTheModels::Security/safe_repo>.

=item C<ERROR: No Ed25519 public key configured for theaidb.org verification.>

Thrown when C<verify_signed_export> is called without a public key.

=item C<ERROR: Invalid Ed25519 public key length (...)> / C<Invalid Ed25519 signature length (...)>

Thrown when decoded key or signature material is not 32 or 64 bytes
respectively.

=item C<ERROR: Ed25519 signature verification FAILED for theaidb.org export!>

Thrown by C<ingest_signed_export> when signature verification fails; payload
JSON is neither decoded nor cached.

=item C<ERROR: Failed to fetch theaidb.org export (E<lt>statusE<gt>).>

Thrown when downloading the export JSON or its detached C<.sig> fails.

=item C<ERROR: Verified theaidb.org export is not a JSON object.>

Thrown if the signed export payload does not decode to a JSON object.

=item C<ERROR: Refusing symlink ...>

Thrown by C<assert_not_symlink> or C<sysopen_nosymlink_ro> if C<cache_dir> or
cache files are symlinks.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. API endpoint URLs,
Ed25519 public keys, and cache directory paths are supplied via constructor
attributes (typically from C<sources.theaidb> in C<ai_config.yaml>).

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Spec>, L<MIME::Base64>.

=item *

CPAN modules: L<Crypt::PK::Ed25519>, L<Feature::Compat::Try>,
L<JSON::MaybeXS>, L<Moo>, L<Path::Tiny>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::HTTP>,
L<AI::SaveTheModels::Integrity::License>, L<AI::SaveTheModels::Role::Source>,
L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. On platforms without POSIX mode bits or C<O_NOFOLLOW>,
symlink refusal falls back to L<AI::SaveTheModels::Security> C<lstat> checks.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

C<fetch_file_manifest> falls back silently from an invalid/unverified local
cache to the live API; callers requiring strictly air-gapped operation should
configure offline HTTP mocking or verify exports via C<ingest_signed_export>.

=item *

In C<discover>, only the first element of C<filters> is sent as the C<tag>
query parameter.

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

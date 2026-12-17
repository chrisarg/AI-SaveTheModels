use v5.36;
use Test2::V0;
use Crypt::PK::Ed25519;
use JSON::MaybeXS qw(encode_json);
use MIME::Base64 qw(encode_base64);
use Path::Tiny qw(tempdir);

use AI::SaveTheModels::Config::ModelSpec;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Source::Registry;
use AI::SaveTheModels::Source::TheAIDB;

my $sha_good = 'a' x 64;
my $sha_bad  = 'b' x 64;

my %MOCK_API = (
    'https://theaidb.org/api/v1/search?limit=5&q=Qwen' => {
        results => [
            { repo_id => 'Qwen/Qwen3-8B-GGUF', license => 'apache-2.0', tags => ['gguf'], file_count => 4, total_bytes => 12_000_000 },
            { repo_id => 'evil/Closed-Qwen',   license => 'proprietary', tags => ['gguf'] },
        ],
    },
    'https://theaidb.org/api/v1/tags'     => { tags => [ 'gguf', 'moe', 'vision' ] },
    'https://theaidb.org/api/v1/trending?limit=3' => { repos => [ { repo_id => 'org/Trending-1', license => 'mit' } ] },
    'https://theaidb.org/api/v1/stats'    => { total_repos => 150000, total_files => 900000 },
    'https://theaidb.org/api/v1/repos/Qwen/Qwen3-8B-GGUF/file-list.json' => {
        source => 'huggingface',
        files  => [
            { path => 'qwen3-8b-Q4_K_M.gguf', size => 5_000_000, sha256 => $sha_good },
            { path => 'README.md',            size => 500,       sha256 => '' },
        ],
    },
    'https://huggingface.co/api/models/Qwen/Qwen3-8B-GGUF/tree/main?recursive=true' => [
        { type => 'file', path => 'qwen3-8b-Q4_K_M.gguf', size => 100, lfs => { size => 5_000_000, oid => $sha_good } },
    ],
);

my $mock_ua = bless {}, 'MockAIDBUA';
{
    no strict 'refs';
    *{'MockAIDBUA::request'} = sub ( $self, $method, $url, $opts ) {
        if ( exists $MOCK_API{$url} ) {
            return {
                success => 1,
                status  => 200,
                headers => { 'content-type' => 'application/json' },
                content => encode_json( $MOCK_API{$url} ),
            };
        }
        return { success => 0, status => 404, reason => 'Not Found', headers => {}, content => '' };
    };
}

my $http = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
my $tmp  = tempdir();

subtest 'TheAIDB API endpoints, discovery, and file resolution' => sub {
    my $aidb = AI::SaveTheModels::Source::TheAIDB->new( http => $http );

    my $stats = $aidb->get_stats;
    is( $stats->{total_repos}, 150000, 'get_stats works' );

    my $tags = $aidb->get_tags;
    is( $tags->{tags}, [ 'gguf', 'moe', 'vision' ], 'get_tags works' );

    my $trending = $aidb->get_trending( limit => 3 );
    is( $trending->{repos}[0]{repo_id}, 'org/Trending-1', 'get_trending works' );

    my $disc = $aidb->discover( searches => ['Qwen'], limit => 5 );
    is( scalar( @{ $disc->{candidates} } ), 1, 'filtered to 1 permissive candidate' );
    is( $disc->{candidates}[0]{repo},    'Qwen/Qwen3-8B-GGUF', 'found Qwen repo' );
    is( $disc->{candidates}[0]{source},  'theaidb',            'tagged with source=theaidb' );
    is( $disc->{stats}{license},         1,                    'skipped proprietary repo' );

    my $spec = AI::SaveTheModels::Config::ModelSpec->new(
        id            => 'qwen3-8b',
        kind          => 'hf_gguf',
        source        => 'theaidb',
        repo          => 'Qwen/Qwen3-8B-GGUF',
        default_quant => '(?i)Q4_K_M\.gguf$',
    );
    my $resolved = $aidb->resolve_files( $spec, models_dir => "$tmp" );
    is( scalar( @{ $resolved->{files} } ), 1, 'filtered manifest to GGUF' );
    is( $resolved->{files}[0]{sha256}, $sha_good, 'extracted SHA256 from theaidb manifest' );
};

subtest 'Multi-source SHA256 cross-verification (HF + TheAIDB)' => sub {
    my $reg = AI::SaveTheModels::Source::Registry->new( http => $http );

    my $ok = $reg->cross_verify_hash(
        'Qwen/Qwen3-8B-GGUF', 'qwen3-8b-Q4_K_M.gguf', $sha_good,
        [ 'huggingface', 'theaidb' ]
    );
    is( $ok->{status}, 'MATCH', 'both sources agree on SHA256' );
    is( $ok->{sources}{huggingface}{status}, 'MATCH', 'HF matched' );
    is( $ok->{sources}{theaidb}{status},     'MATCH', 'TheAIDB matched' );

    my $bad = $reg->cross_verify_hash(
        'Qwen/Qwen3-8B-GGUF', 'qwen3-8b-Q4_K_M.gguf', $sha_bad,
        [ 'huggingface', 'theaidb' ]
    );
    is( $bad->{status}, 'MISMATCH', 'detects hash mismatch across sources' );
};

subtest 'Crypt::PK::Ed25519 signed export verification & offline cache ingestion' => sub {
    my $kp       = Crypt::PK::Ed25519->new->generate_key;
    my $pub_b64  = encode_base64( $kp->export_key_raw('public'), '' );
    my $pub_hex  = unpack( 'H*', $kp->export_key_raw('public') );
    my $pub_pem  = $kp->export_key_pem('public');

    my $export_payload = encode_json(
        {
            version => 1,
            repos   => {
                'offline/Cached-Model' => {
                    source => 'huggingface',
                    files  => [
                        { path => 'weights.gguf', size => 4200, sha256 => $sha_good },
                    ],
                },
            },
        }
    );
    my $sig_raw = $kp->sign_message($export_payload);
    my $sig_b64 = encode_base64( $sig_raw, '' );
    my $sig_hex = unpack( 'H*', $sig_raw );

    my $cache_dir = $tmp->child('theaidb-cache');
    my $aidb = AI::SaveTheModels::Source::TheAIDB->new(
        http       => $http,
        public_key => $pub_b64,
        cache_dir  => "$cache_dir",
    );

    ok( $aidb->verify_signed_export( $export_payload, $sig_b64 ), 'verifies base64 pubkey + base64 sig' );
    ok( $aidb->verify_signed_export( $export_payload, $sig_hex, $pub_hex ), 'verifies hex pubkey + hex sig' );
    ok( $aidb->verify_signed_export( $export_payload, $sig_raw, $pub_pem ), 'verifies PEM pubkey + raw sig' );
    ok( !$aidb->verify_signed_export( $export_payload . ' ', $sig_b64 ), 'rejects 1-byte tampered export' );

    like(
        dies {
            $aidb->ingest_signed_export(
                payload   => $export_payload . 'tamper',
                signature => $sig_b64,
            );
        },
        qr/Ed25519 signature verification FAILED/,
        'refuses to cache tampered export'
    );
    ok( !$cache_dir->child('verified_export.json')->exists, 'cache file not written on forged export' );

    my $decoded = $aidb->ingest_signed_export(
        payload   => $export_payload,
        signature => $sig_b64,
    );
    is( $decoded->{version}, 1, 'ingested valid signed export' );
    ok( $cache_dir->child('verified_export.json')->is_file, 'persisted verified export cache' );

    # Confirm offline resolution uses the verified local cache (without hitting HTTP!)
    my $cached_files = $aidb->fetch_file_manifest('offline/Cached-Model');
    is( $cached_files->[0]{sha256}, $sha_good, 'served verified manifest from offline cache' );
};

done_testing;

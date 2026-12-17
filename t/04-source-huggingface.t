use v5.36;
use Test2::V0;
use JSON::MaybeXS qw(encode_json);
use Path::Tiny qw(tempdir);

use AI::SaveTheModels::Config::ModelSpec;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::License;
use AI::SaveTheModels::Source::Registry;

my $sha_q4   = '1' x 64;
my $sha_q8   = '2' x 64;
my $sha_mm   = '3' x 64;
my $sha_wh   = '4' x 64;
my $sha_vae  = '5' x 64;
my $sha_clip = '6' x 64;
my $sha_t5   = '7' x 64;

my %MOCK_GET = (
    'https://huggingface.co/api/models/org/Demo-GGUF/tree/main?recursive=true' => [
        { type => 'file', path => 'README.md', size => 120 },
        { type => 'file', path => 'demo-Q4_K_M.gguf', size => 100, lfs => { size => 4_000_000, oid => $sha_q4 } },
        { type => 'file', path => 'demo-Q8_0.gguf',   size => 100, lfs => { size => 8_000_000, oid => $sha_q8 } },
        { type => 'file', path => 'demo-BF16.gguf',   size => 100, lfs => { size => 16_000_000, oid => '9' x 64 } },
        { type => 'file', path => 'mmproj-F16.gguf',  size => 100, lfs => { size => 500_000,   oid => $sha_mm } },
    ],
    'https://huggingface.co/api/models/ggerganov/whisper.cpp/tree/main?recursive=true' => [
        { type => 'file', path => 'ggml-large-v3-turbo.bin', size => 100, lfs => { size => 1_500_000, oid => $sha_wh } },
    ],
    'https://huggingface.co/api/models/akashmjn/tinydiarize-whisper.cpp/tree/main?recursive=true' => [
        { type => 'file', path => 'ggml-small.en-tdrz.bin', size => 100, lfs => { size => 488_000, oid => $sha_wh } },
    ],
    'https://huggingface.co/api/models/ffxvs/vae-flux/tree/main?recursive=true' => [
        { type => 'file', path => 'ae.safetensors', size => 100, lfs => { size => 335_000, oid => $sha_vae } },
    ],
    'https://huggingface.co/api/models/comfyanonymous/flux_text_encoders/tree/main?recursive=true' => [
        { type => 'file', path => 'clip_l.safetensors', size => 100, lfs => { size => 246_000, oid => $sha_clip } },
    ],
    'https://huggingface.co/api/models/city96/t5-v1_1-xxl-encoder-gguf/tree/main?recursive=true' => [
        { type => 'file', path => 't5-v1_1-xxl-encoder-Q4_K_M.gguf', size => 100, lfs => { size => 2_900_000, oid => $sha_t5 } },
    ],
    'https://huggingface.co/api/models?limit=10&sort=lastModified&author=org' => [
        { id => 'org/Open-GGUF',      gated => 0, cardData => { license => [ 'cc-by-nc-4.0', 'apache-2.0' ] }, tags => ['gguf'], lastModified => '2026-04-01' },
        { id => 'org/Gated-Model',    gated => 1, cardData => { license => 'mit' }, tags => [] },
        { id => 'org/Closed-Model',   gated => 0, cardData => { license => 'other' }, tags => [] },
        { id => 'org/Evil-Lic-Model', gated => 0, cardData => { license => "mit\ninfra:\n  - name: pwn" }, tags => [] },
        { id => 'org/Demo-GGUF',      gated => 0, cardData => { license => 'mit' }, tags => ['gguf'] },
    ],
);

my $tree_calls = 0;
my $mock_ua    = bless {}, 'MockHFUA';
{
    no strict 'refs';
    *{'MockHFUA::request'} = sub ( $self, $method, $url, $opts ) {
        $tree_calls++ if $url =~ m{/tree/};
        if ( $method eq 'HEAD' ) {
            return { success => 1, status => 200, headers => { 'content-length' => '12345' }, content => '' };
        }
        if ( exists $MOCK_GET{$url} ) {
            return {
                success => 1,
                status  => 200,
                headers => { 'content-type' => 'application/json' },
                content => encode_json( $MOCK_GET{$url} ),
            };
        }
        return { success => 0, status => 404, reason => 'Not Found', headers => {}, content => '' };
    };
}

my $http = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
my $reg  = AI::SaveTheModels::Source::Registry->new( http => $http );
my $tmp  = tempdir();

subtest 'License policy dual-license resolution & injection blocking' => sub {
    my $pol = AI::SaveTheModels::Integrity::License->new;
    is( $pol->extract_license( { cardData => { license => [ 'cc-by-nc-4.0', 'apache-2.0' ] } } ),
        'apache-2.0', 'picks permissive license from dual-license array' );
    is( $pol->normalize_license("mit\ninfra: bad"), '', 'rejects newline injection in license' );
    ok( $pol->is_allowed('mit'),        'mit allowed' );
    ok( !$pol->is_allowed('proprietary'), 'proprietary rejected' );
};

subtest 'HuggingFace GGUF, mmproj, exclude_regex & memoization' => sub {
    my $spec = AI::SaveTheModels::Config::ModelSpec->new(
        id            => 'demo-llm',
        tier          => 'sweetspot',
        kind          => 'hf_gguf',
        repo          => 'org/Demo-GGUF',
        default_quant => '(?i)Q4_K_M\.gguf$',
        mmproj        => '(?i)mmproj.*\.gguf$',
        exclude_regex => '(?i)bf16\.gguf$',
    );

    my $res = $reg->resolve_model( $spec, models_dir => "$tmp" );
    is( scalar( @{ $res->{files} } ), 3, 'selected Q4 + Q8 + mmproj, excluded BF16 & README' );
    like( $res->{default_file}, qr/demo-Q4_K_M\.gguf\z/, 'picked default_quant' );
    like( $res->{mmproj},       qr/mmproj-F16\.gguf\z/,  'picked mmproj' );

    # Memoization check
    my $before = $tree_calls;
    $reg->get('huggingface')->list_files_recursive('org/Demo-GGUF');
    is( $tree_calls, $before, 'recursive tree listing is memoized' );

    my $vh = $reg->get('huggingface')->verify_hash( 'org/Demo-GGUF', 'demo-Q4_K_M.gguf', $sha_q4 );
    is( $vh->{status}, 'MATCH', 'verify_hash matches lfs.oid' );
};

subtest 'sd_flux auxiliary URLs resolve HF lfs.oid SHA256' => sub {
    my $flux = AI::SaveTheModels::Config::ModelSpec->new(
        id         => 'flux-demo',
        tier       => 'image',
        kind       => 'sd_flux',
        repo       => 'org/Demo-GGUF',
        vae_url    => 'https://huggingface.co/ffxvs/vae-flux/resolve/main/ae.safetensors',
        clip_l_url => 'https://huggingface.co/comfyanonymous/flux_text_encoders/resolve/main/clip_l.safetensors',
        t5xxl_url  => 'https://huggingface.co/city96/t5-v1_1-xxl-encoder-gguf/resolve/main/t5-v1_1-xxl-encoder-Q4_K_M.gguf',
    );
    my $res = $reg->resolve_model( $flux, models_dir => "$tmp" );
    my ($vae) = grep { $_->{rel_path} eq 'ae.safetensors' } @{ $res->{files} };
    is( $vae->{sha256}, $sha_vae, 'resolved VAE lfs.oid SHA256 automatically' );
    is( $vae->{size},   335_000,  'resolved VAE LFS byte size' );
};

subtest 'Whisper standard and tinydiarize repo routing' => sub {
    my $w1 = AI::SaveTheModels::Config::ModelSpec->new(
        id     => 'whisper-v3',
        kind   => 'whisper',
        source => 'whisper',
        model  => 'large-v3-turbo',
    );
    my $r1 = $reg->resolve_model( $w1, models_dir => "$tmp" );
    is( $r1->{files}[0]{repo},   'ggerganov/whisper.cpp', 'standard whisper repo' );
    is( $r1->{files}[0]{sha256}, $sha_wh,                 'whisper lfs.oid resolved' );

    my $w2 = AI::SaveTheModels::Config::ModelSpec->new(
        id     => 'whisper-tdrz',
        kind   => 'whisper',
        source => 'whisper',
        model  => 'small.en-tdrz',
    );
    my $r2 = $reg->resolve_model( $w2, models_dir => "$tmp" );
    is( $r2->{files}[0]{repo}, 'akashmjn/tinydiarize-whisper.cpp', 'tinydiarize repo routed' );
};

subtest 'DirectURL standalone HTTPS resolution' => sub {
    my $du = AI::SaveTheModels::Config::ModelSpec->new(
        id        => 'custom-bin',
        kind      => 'direct_url',
        source    => 'direct_url',
        model_url => 'https://example.org/models/weights.bin',
        filename  => 'weights.bin',
        sha256    => 'a' x 64,
    );
    my $res = $reg->resolve_model( $du, models_dir => "$tmp" );
    is( $res->{files}[0]{size},   12345,    'HEAD content-length resolved' );
    is( $res->{files}[0]{sha256}, 'a' x 64, 'preserved explicit sha256' );
};

subtest 'HuggingFace discovery filters gated, license, injection, and known repos' => sub {
    my $disc = $reg->get('huggingface')->discover(
        authors     => ['org'],
        limit       => 10,
        known_repos => { 'org/demo-gguf' => 1 },
    );
    is( scalar( @{ $disc->{candidates} } ), 1, 'exactly 1 valid new candidate discovered' );
    is( $disc->{candidates}[0]{repo},    'org/Open-GGUF', 'selected Open-GGUF' );
    is( $disc->{candidates}[0]{license}, 'apache-2.0',    'picked apache-2.0 from dual license' );
    is( $disc->{candidates}[0]{kind},    'hf_gguf',       'inferred hf_gguf' );
    is( $disc->{stats}{known},   1, 'skipped already-known repo' );
    is( $disc->{stats}{gated},   1, 'skipped gated repo' );
    is( $disc->{stats}{license}, 2, 'skipped non-permissive & injected-license repos' );
};

done_testing;

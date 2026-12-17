use v5.36;
use Test2::V0;
use Digest::SHA qw(sha256_hex);
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels::Downloader::Curl;
use AI::SaveTheModels::Platform qw(is_win);
use AI::SaveTheModels::Transfer::Pool;
use AI::SaveTheModels::Transfer::QueueItem;

my $tmp        = tempdir();
my $models_dir = $tmp->child('models');
$models_dir->mkpath;

my $p1 = 'ALPHA_WEIGHTS_' . ( '1' x 500 );
my $p2 = 'BETA_WEIGHTS__' . ( '2' x 500 );
my $p3 = 'GAMMA_WEIGHTS_' . ( '3' x 500 );

my $s1 = sha256_hex($p1);
my $s2 = sha256_hex($p2);
my $s3 = sha256_hex($p3);

# Create a local stub "curl" executable script driven by Perl ($^X) so Proc::Background
# runs real OS child processes across POSIX (and tests parallel execution, retries, and 416/corruption).
my $state_file = $tmp->child('stub_state.txt');
my $stub_curl  = $tmp->child('fake_curl');
my $perl_exe   = $^X;

my $stub_code = <<"PERL";
#!$perl_exe
use strict;
use warnings;
my (\$out, \$url, \$resume) = ('', '', 0);
for (my \$i = 0; \$i < \@ARGV; \$i++) {
    if (\$ARGV[\$i] eq '-o' && \$i + 1 < \@ARGV) { \$out = \$ARGV[++\$i]; }
    elsif (\$ARGV[\$i] eq '-C') { \$resume = 1; \$i++; }
    elsif (\$ARGV[\$i] =~ m{^https://}) { \$url = \$ARGV[\$i]; }
}
my %DATA = (
    'https://example.org/a.gguf' => '$p1',
    'https://example.org/b.gguf' => '$p2',
    'https://example.org/c.gguf' => '$p3',
);
if (\$url eq 'https://example.org/fail.gguf') {
    exit 22;
}
# Fail once on b.gguf to test inline retry recovery
if (\$url eq 'https://example.org/b.gguf' && !-e '$state_file') {
    open my \$sf, '>', '$state_file';
    print \$sf "1\\n";
    close \$sf;
    exit 56;
}
my \$body = \$DATA{\$url} // exit 22;
if (\$resume && -f \$out) {
    my \$sz = -s \$out;
    open my \$fh, '>>:raw', \$out or exit 1;
    print \$fh substr(\$body, \$sz);
    close \$fh;
} else {
    open my \$fh, '>:raw', \$out or exit 1;
    print \$fh \$body;
    close \$fh;
}
exit 0;
PERL

$stub_curl->spew_raw($stub_code);
chmod 0755, "$stub_curl" unless is_win();

SKIP: {
    skip 'Perl shebang stub requires POSIX executable bit', 1 if is_win();

    my $dl = AI::SaveTheModels::Downloader::Curl->new(
        explicit_path => "$stub_curl",
        timeout       => 15,
    );
    ok( $dl->check_available, 'stub curl executable detected' );

    my $d1 = $models_dir->child('m1/a.gguf');
    my $d2 = $models_dir->child('m1/b.gguf');
    my $d3 = $models_dir->child('m2/c.gguf');

    # Pre-seed corrupted .part for c.gguf so Round 2 recovery is exercised inside Proc::Background pool
    $d3->parent->mkpath;
    path("$d3.part")->spew_raw( 'BAD' x 10 );

    my $pool = AI::SaveTheModels::Transfer::Pool->new(
        models_dir       => "$models_dir",
        downloader       => $dl,
        parallel         => 3,
        verify           => 1,
        retries          => 3,
        retry_passes     => 1,
        retry_wait       => 0,
        backoff_base     => 0,
        progress_enabled => 0,
        quiet            => 1,
    );

    # Include duplicate destination item to verify deduplication
    my $items = [
        { model_id => 'm1', url => 'https://example.org/a.gguf', dest => "$d1", size => length($p1), sha256 => $s1 },
        { model_id => 'm1', url => 'https://example.org/a.gguf', dest => "$d1", size => length($p1), sha256 => $s1 },
        { model_id => 'm1', url => 'https://example.org/b.gguf', dest => "$d2", size => length($p2), sha256 => $s2 },
        { model_id => 'm2', url => 'https://example.org/c.gguf', dest => "$d3", size => length($p3), sha256 => $s3 },
    ];

    my $res = $pool->run($items);
    is( $res->{ok}, 1, 'parallel Proc::Background batch succeeded' );
    is( scalar( @{ $res->{succeeded} } ), 3, 'deduplicated 4->3 items and completed all 3' );
    is( scalar( @{ $res->{failed} } ),    0, '0 failed items after inline retry + Round-2 recovery' );
    is( $d1->slurp_raw, $p1, 'a.gguf verified and promoted' );
    is( $d2->slurp_raw, $p2, 'b.gguf recovered after transient exit 56' );
    is( $d3->slurp_raw, $p3, 'c.gguf recovered from corrupt .part via Round 2' );
    ok( $models_dir->child('.verified_hashes.json')->is_file, 'flushed .verified_hashes.json ledger' );

    # Second run should skip all 3 via cached-sha256 without spawning curl
    my $res2 = $pool->run($items);
    is( $res2->{ok}, 1, 'second run succeeded' );
    is(
        [ map { $_->{skipped} } @{ $res2->{succeeded} } ],
        [ 'cached-sha256', 'cached-sha256', 'cached-sha256' ],
        'all 3 files fast-skipped from ledger'
    );

    # Failing item returns ok=0 and exit_code=1
    my $fail_res = $pool->run(
        [
            {
                model_id => 'mfail',
                url      => 'https://example.org/fail.gguf',
                dest     => $models_dir->child('mfail/fail.gguf')->stringify,
                size     => 100,
                sha256   => '0' x 64,
            }
        ]
    );
    is( $fail_res->{ok},        0, 'failed item marks batch ok=0' );
    is( $fail_res->{exit_code}, 1, 'failed batch returns exit_code 1' );
}

done_testing;

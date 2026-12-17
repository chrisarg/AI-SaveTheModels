use v5.36;
use Test2::V0;
use Digest::SHA qw(sha256_hex);
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels::Downloader::HTTPTiny;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Transfer::QueueItem;
use AI::SaveTheModels::Transfer::Worker;

my $tmp     = tempdir();
my $payload = '0123456789ABCDEF' x 64;    # 1024 bytes
my $sha_ok  = sha256_hex($payload);

subtest 'Pure-Perl HTTPTiny Range resume, HTTP 416 reset, and atomic promotion' => sub {
    my $calls = 0;
    my $mock_ua = bless {}, 'MockRangeUA';
    {
        no strict 'refs';
        *{'MockRangeUA::request'} = sub ( $self, $method, $url, $opts ) {
            $calls++;
            my $range = $opts->{headers}{Range} // '';
            my $cb    = $opts->{data_callback};

            # Simulate HTTP 416 if range exceeds payload
            if ( $range =~ /\Abytes=(\d+)-\z/ ) {
                my $off = $1 + 0;
                if ( $off > length($payload) ) {
                    return { success => 0, status => 416, reason => 'Range Not Satisfiable', headers => {}, content => '' };
                }
                my $rem = substr( $payload, $off );
                my $resp = { success => 1, status => 206, headers => {} };
                $cb->( $rem, $resp ) if $cb;
                return $resp;
            }

            my $resp = { success => 1, status => 200, headers => {} };
            $cb->( $payload, $resp ) if $cb;
            return $resp;
        };
    }

    my $http   = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
    my $dl     = AI::SaveTheModels::Downloader::HTTPTiny->new( http => $http );
    my $ledger = AI::SaveTheModels::Integrity::Ledger->new( ledger_path => "$tmp/.verified_hashes.json" );
    my $worker = AI::SaveTheModels::Transfer::Worker->new( verify => 1, retries => 3, backoff_base => 0 );

    my $dest = $tmp->child('m1/weights.gguf');
    my $item = AI::SaveTheModels::Transfer::QueueItem->new(
        model_id => 'm1',
        url      => 'https://example.org/weights.gguf',
        dest     => "$dest",
        size     => length($payload),
        sha256   => $sha_ok,
    );

    # Pre-seed valid partial .part file (first 256 bytes) -> should resume via HTTP 206
    $dest->parent->mkpath;
    path( $item->part_path )->spew_raw( substr( $payload, 0, 256 ) );

    my $r1 = $worker->process_item( $item, $dl, $ledger );
    ok( $r1->{ok}, 'resumed and promoted cleanly' );
    is( $r1->{verified}, 1, 'SHA256 verified' );
    is( $r1->{rounds},   1, 'completed in Round 1' );
    ok( $dest->is_file, 'final file exists' );
    ok( !path( $item->part_path )->exists, '.part removed on atomic promote' );
    is( $dest->slurp_raw, $payload, 'exact bytes match' );

    # Second run fast-skips via cached ledger
    my $before_calls = $calls;
    my $r2 = $worker->process_item( $item, $dl, $ledger );
    is( $r2->{skipped}, 'cached-sha256', 'fast-skipped via stat-fingerprint ledger' );
    is( $calls, $before_calls, 'zero HTTP calls on cached skip' );

    # Pre-seed CORRUPTED partial .part file -> Round 1 fails SHA256, Round 2 cleanly re-downloads!
    $dest->remove;
    $ledger->forget("$dest");
    path( $item->part_path )->spew_raw( 'X' x 256 );
    my $r3 = $worker->process_item( $item, $dl, $ledger );
    ok( $r3->{ok}, 'recovered from corrupted .part via Round 2' );
    is( $r3->{rounds}, 2, 'triggered Round 2 clean download' );
    is( $dest->slurp_raw, $payload, 'clean Round 2 bytes promoted' );

    # Pre-seed OVERSIZED partial .part -> triggers HTTP 416 range reset & retries cleanly!
    $dest->remove;
    $ledger->forget("$dest");
    path( $item->part_path )->spew_raw( 'Z' x 2048 );
    my $r4 = $worker->process_item( $item, $dl, $ledger );
    ok( $r4->{ok}, 'recovered from HTTP 416 oversized .part' );
    is( $dest->slurp_raw, $payload, 'exact bytes after 416 reset' );
};

done_testing;

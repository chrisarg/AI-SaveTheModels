use v5.36;
use Test2::V0;

BEGIN {
    if ( !$ENV{LIVE_TESTING} ) {
        plan skip_all => 'Set LIVE_TESTING=1 to run live Hugging Face & theaidb.org API tests';
    }
}

use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Source::HuggingFace;
use AI::SaveTheModels::Source::TheAIDB;

my $http = AI::SaveTheModels::HTTP->new( timeout => 30, retries => 2 );

subtest 'Live Hugging Face API smoke test' => sub {
    my $hf    = AI::SaveTheModels::Source::HuggingFace->new( http => $http );
    my $files = $hf->list_files_recursive('ggml-org/bge-m3-Q8_0-GGUF');
    ok( ref($files) eq 'ARRAY' && @$files > 0, 'fetched real file tree for ggml-org/bge-m3-Q8_0-GGUF' );
    my ($gguf) = grep { $_->{path} =~ /\.gguf\z/i } @$files;
    ok( defined $gguf, 'found GGUF file in tree' );
    like( $gguf->{sha256}, qr/\A[0-9a-f]{64}\z/, 'extracted 64-hex lfs.oid SHA256' );
};

subtest 'Live theaidb.org API smoke test' => sub {
    my $aidb = AI::SaveTheModels::Source::TheAIDB->new( http => $http );
    my $stats = eval { $aidb->get_stats };
    if ( $@ ) {
        diag("theaidb.org /api/v1/stats returned error (may be rate-limited or offline): $@");
        pass('theaidb.org error handled cleanly');
    }
    else {
        ok( ref($stats) eq 'HASH', 'fetched JSON stats object from theaidb.org' );
    }
};

done_testing;

use v5.36;
use Test2::V0;
use Digest::SHA qw(sha256_hex);
use JSON::MaybeXS qw(encode_json);
use Path::Tiny qw(tempdir);

use AI::SaveTheModels::Config::Loader;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::Auditor;
use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Source::Registry;

my $tmp        = tempdir();
my $models_dir = $tmp->child('models');
$models_dir->child('demo')->mkpath;

my $payload = "REAL WEIGHT BYTES 1234567890";
my $sha_ok  = sha256_hex($payload);
my $wfile   = $models_dir->child('demo/model-Q4_K_M.gguf');
$wfile->spew_raw($payload);

subtest 'Ledger stat-fingerprint cache and stale invalidation' => sub {
    my $ledger_file = $models_dir->child('.verified_hashes.json');
    my $ledger = AI::SaveTheModels::Integrity::Ledger->new( ledger_path => "$ledger_file" );

    ok( !$ledger->is_cached_verified( "$wfile", $sha_ok ), 'not cached initially' );
    $ledger->record( "$wfile", $sha_ok );
    ok( $ledger->is_cached_verified( "$wfile", $sha_ok ), 'cached after record' );
    ok( !$ledger->is_cached_verified( "$wfile", '0' x 64 ), 'invalidates if upstream sha256 changes' );

    $ledger->flush;
    ok( $ledger_file->is_file, 'flushed ledger JSON to disk' );

    # Reload from disk
    my $reloaded = AI::SaveTheModels::Integrity::Ledger->new( ledger_path => "$ledger_file" );
    ok( $reloaded->is_cached_verified( "$wfile", $sha_ok ), 'reloaded ledger matches unchanged file' );

    # Modify file size/mtime -> stat fingerprint invalidates cache
    $wfile->spew_raw( $payload . 'X' );
    ok( !$reloaded->is_cached_verified( "$wfile", $sha_ok ), 'stat change invalidates cached entry' );

    # Restore original content
    $wfile->spew_raw($payload);
};

subtest 'Online auditor with HF + TheAIDB cross-verification' => sub {
    my $aidb_sha = $sha_ok;
    my $mock_ua  = bless {}, 'MockAuditUA';
    {
        no strict 'refs';
        *{'MockAuditUA::request'} = sub ( $self, $method, $url, $opts ) {
            if ( $url =~ m{huggingface\.co/api/models/org/Demo-GGUF/tree/main} ) {
                return {
                    success => 1,
                    status  => 200,
                    headers => {},
                    content => encode_json(
                        [
                            {
                                type => 'file',
                                path => 'model-Q4_K_M.gguf',
                                size => 10,
                                lfs  => { size => length($payload), oid => $sha_ok },
                            },
                        ]
                    ),
                };
            }
            if ( $url =~ m{theaidb\.org/api/v1/repos/org/Demo-GGUF/file-list\.json} ) {
                return {
                    success => 1,
                    status  => 200,
                    headers => {},
                    content => encode_json(
                        {
                            files => [
                                {
                                    path   => 'model-Q4_K_M.gguf',
                                    size   => length($payload),
                                    sha256 => $aidb_sha,
                                },
                            ],
                        }
                    ),
                };
            }
            return { success => 0, status => 404, reason => 'Not Found', headers => {}, content => '' };
        };
    }

    my $yaml = <<'YAML';
schema_version: 2
defaults:
  verify_sources: [huggingface, theaidb]
models:
  - id: demo
    tier: sweetspot
    kind: hf_gguf
    repo: org/Demo-GGUF
YAML
    my $schema  = AI::SaveTheModels::Config::Loader->load_string($yaml);
    my $http    = AI::SaveTheModels::HTTP->new( ua => $mock_ua, backoff_base => 0 );
    my $sources = AI::SaveTheModels::Source::Registry->new( http => $http );
    my $auditor = AI::SaveTheModels::Integrity::Auditor->new( sources => $sources );

    my $rep = $auditor->audit_online( $schema, models_dir => "$models_dir" );
    is( $rep->{ok}, 1, 'online dual-source audit passes when HF and TheAIDB agree' );
    is( $rep->{results}[0]{cross_verify}{status}, 'MATCH', 'cross_verify recorded MATCH' );

    # Simulate TheAIDB reporting a conflicting SHA256 (compromised origin detection!)
    $aidb_sha = 'f' x 64;
    my $sources2 = AI::SaveTheModels::Source::Registry->new( http => $http );
    my $auditor2 = AI::SaveTheModels::Integrity::Auditor->new( sources => $sources2 );
    my $rep2     = $auditor2->audit_online( $schema, models_dir => "$models_dir" );
    is( $rep2->{ok},           0, 'fails when independent source disagrees on SHA256' );
    is( $rep2->{counts}{FAIL}, 1, '1 FAIL on cross-source mismatch' );
};

done_testing;

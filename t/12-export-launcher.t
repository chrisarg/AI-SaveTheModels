use v5.36;
use Test2::V0;
use IPC::Run3 qw(run3);
use Path::Tiny qw(tempdir);

use AI::SaveTheModels::Catalog::Installed;

my $tmp = tempdir();
my $w1  = $tmp->child('models/qwen3/model.gguf');
$w1->parent->mkpath;
$w1->spew_raw('gguf');

my $cat_path = $tmp->child('.installed_catalog.json');
my $cat      = AI::SaveTheModels::Catalog::Installed->new( catalog_path => "$cat_path" );

subtest 'Merge, prune deleted models, and export syntax-valid standalone run_model.pl' => sub {
    my $merged = $cat->merge_and_save(
        {
            'qwen3-14b' => {
                type    => 'llm',
                dir     => $w1->parent->stringify,
                default => "$w1",
                flags   => '-ngl 99 -ot ".ffn_.*_exps.=CPU"',
                # Attempt to inject a disallowed key
                evil_key => '$(rm -rf /)',
            },
            'deleted-model' => {
                type    => 'llm',
                dir     => "$tmp/models/gone",
                default => "$tmp/models/gone/missing.gguf",
            },
        }
    );

    ok( exists $merged->{'qwen3-14b'},     'retained existing model' );
    ok( !exists $merged->{'deleted-model'}, 'pruned deleted model' );
    ok( !exists $merged->{'qwen3-14b'}{evil_key}, 'stripped non-whitelisted catalog key' );

    my $launcher = $tmp->child('run_model.pl');
    $cat->export_standalone_launcher(
        "$launcher",
        llama_bin   => '/opt/bin/llama-server',
        sd_bin      => '/opt/bin/sd-cli',
        whisper_bin => '/opt/bin/whisper-cli',
        strata_bin  => '/opt/bin/strata-server',
        venv_py     => '/opt/venv/bin/python',
    );
    ok( $launcher->is_file, 'generated standalone run_model.pl' );

    my ( $out, $err ) = ( '', '' );
    run3( [ $^X, '-c', "$launcher" ], \undef, \$out, \$err );
    is( $?, 0, 'generated run_model.pl passes perl -c syntax check' ) or diag($err);

    ( $out, $err ) = ( '', '' );
    run3( [ $^X, "$launcher", '--help' ], \undef, \$out, \$err );
    is( $?, 0, 'generated run_model.pl --help exits 0' );
    like( $out, qr/qwen3-14b\s+\(llm\)/, '--help lists installed qwen3-14b model' );
};

done_testing;

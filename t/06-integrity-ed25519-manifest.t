use v5.36;
use Test2::V0;
use Path::Tiny qw(tempdir);

use AI::SaveTheModels::Integrity::Auditor;
use AI::SaveTheModels::Integrity::Manifest;

my $tmp        = tempdir();
my $models_dir = $tmp->child('models');
$models_dir->child('m1')->mkpath;
$models_dir->child('m2')->mkpath;

my $f1 = $models_dir->child('m1/weights-Q4_K_M.gguf');
my $f2 = $models_dir->child('m2/config.json');
$f1->spew_raw("GGUF\x00" . ( 'A' x 1024 ));
$f2->spew_raw('{"arch":"llama"}');

# Ignored files (.part and hidden files)
$models_dir->child('m1/partial.gguf.part')->spew_raw('incomplete');
$models_dir->child('.verified_hashes.json')->spew_raw('{}');

my $manifest_path = $tmp->child('archive-manifest.json');
my $keys          = AI::SaveTheModels::Integrity::Manifest->generate_keypair;

subtest 'Export manifest + Ed25519 signing and verification' => sub {
    my $m = AI::SaveTheModels::Integrity::Manifest->export_dir(
        "$models_dir",
        "$manifest_path",
        sign_key => $keys->{private_pem},
    );
    is( $m->{manifest_version}, 1, 'manifest version 1' );
    is( $m->{file_count},       2, 'exported exactly 2 non-hidden non-part files' );
    ok( $tmp->child('archive-manifest.json.sig')->is_file, 'wrote detached .sig file' );

    ok(
        AI::SaveTheModels::Integrity::Manifest->verify_manifest_signature(
            "$manifest_path", $keys->{public_b64}
        ),
        'verified signature with base64 public key'
    );
    ok(
        AI::SaveTheModels::Integrity::Manifest->verify_manifest_signature(
            "$manifest_path", $keys->{public_pem}
        ),
        'verified signature with PEM public key'
    );
};

subtest 'Offline air-gapped audit detects clean, 1-byte bit-rot, and missing files' => sub {
    my $auditor = AI::SaveTheModels::Integrity::Auditor->new;

    my $ok_report = $auditor->audit_offline(
        "$models_dir", "$manifest_path", public_key => $keys->{public_b64}
    );
    is( $ok_report->{ok},           1, 'clean offline audit passes' );
    is( $ok_report->{counts}{PASS}, 2, '2 PASS' );
    is( $ok_report->{counts}{FAIL}, 0, '0 FAIL' );

    # Flip 1 byte in f1 (same file size -> silent bit-rot!)
    my $bytes = $f1->slurp_raw;
    substr( $bytes, 100, 1, 'B' );
    $f1->spew_raw($bytes);

    my $rot_report = $auditor->audit_offline(
        "$models_dir", "$manifest_path", public_key => $keys->{public_b64}
    );
    is( $rot_report->{ok},           0, 'bit-rot audit fails' );
    is( $rot_report->{counts}{FAIL}, 1, '1 FAIL detected for 1-byte bit-rot' );
    is( $rot_report->{counts}{PASS}, 1, '1 PASS for untouched file' );

    # Delete f2 -> MISSING
    $f2->remove;
    my $miss_report = $auditor->audit_offline( "$models_dir", "$manifest_path" );
    is( $miss_report->{counts}{MISSING}, 1, 'detects MISSING file' );
    is( $miss_report->{counts}{FAIL},    1, 'retains FAIL for corrupted file' );

    # Tamper manifest -> Ed25519 rejects before auditing
    my $orig_m = $manifest_path->slurp_raw;
    $manifest_path->spew_raw( $orig_m . ' ' );
    like(
        dies {
            $auditor->audit_offline(
                "$models_dir", "$manifest_path", public_key => $keys->{public_b64}
            );
        },
        qr/Ed25519 signature verification FAILED/,
        'tampered manifest rejected by Ed25519 check'
    );
};

done_testing;

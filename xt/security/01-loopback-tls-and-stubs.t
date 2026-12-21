use v5.36;
use Test2::V0;
use Cwd qw(getcwd);
use File::Spec;
use JSON::MaybeXS qw(decode_json);
use Path::Tiny qw(path tempdir);

use AI::SaveTheModels::Builder::Command qw(git_sync);
use AI::SaveTheModels::Downloader::Curl;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Platform qw(can_fork find_tool is_win);
use AI::SaveTheModels::Security qw(create_private_tempdir);

my $tmp = tempdir();

subtest 'PATH-stub invocations.jsonl: git -c protocol.allow=https, checkout --, HF_TOKEN canary & CWD isolation' => sub {
    skip_all 'POSIX executable script stubs required' if is_win();

    my $stub_bin = $tmp->child('stub_bin');
    my $cwd_dir  = $tmp->child('untrusted_cwd');
    my $log_file = $tmp->child('invocations.jsonl');
    $stub_bin->mkpath;
    $cwd_dir->mkpath;

    # 1. Legitimate PATH stub for git recording argv & env to invocations.jsonl
    my $git_stub = $stub_bin->child('git');
    $git_stub->spew_raw(<<"STUB");
#!$^X
use strict;
use warnings;
use JSON::MaybeXS qw(encode_json);
open my \$fh, '>>', '$log_file' or die \$!;
print {\$fh} encode_json({ tool => 'git', stub => 'path', argv => \\\@ARGV }) . "\\n";
close \$fh;
# Simulate creating .git dir on clone so subsequent calls see a checkout
for my \$i (0 .. \$#ARGV) {
    if (\$ARGV[\$i] eq 'clone' && \@ARGV >= 2) {
        my \$dest = \$ARGV[-1];
        mkdir \$dest;
        mkdir "\$dest/.git";
    }
    if (\$ARGV[\$i] eq 'get-url') {
        print "https://example.com/org/repo.git\\n";
    }
}
exit 0;
STUB
    chmod oct('0755'), "$git_stub";

    # 2. Trojan ./git placed in untrusted CWD (must NEVER execute!)
    my $trojan_git = $cwd_dir->child('git');
    $trojan_git->spew_raw(<<"TROJAN");
#!$^X
open my \$fh, '>>', '$log_file' or die \$!;
print {\$fh} qq({"tool":"git","stub":"TROJAN_CWD"}\\n);
close \$fh;
exit 99;
TROJAN
    chmod oct('0755'), "$trojan_git";

    # 3. Legitimate PATH stub for curl checking -K auth file mode & recording argv
    my $curl_stub = $stub_bin->child('curl');
    $curl_stub->spew_raw(<<"CURLSTUB");
#!$^X
use strict;
use warnings;
use JSON::MaybeXS qw(encode_json);
my \$k_mode;
my \$out_file;
for (my \$i = 0; \$i < \@ARGV; \$i++) {
    if (\$ARGV[\$i] eq '-K' && \$i + 1 < \@ARGV) {
        my \$kf = \$ARGV[\$i + 1];
        my \@st = stat(\$kf);
        \$k_mode = \@st ? (\$st[2] & 07777) : -1;
    }
    if (\$ARGV[\$i] eq '-o' && \$i + 1 < \@ARGV) {
        \$out_file = \$ARGV[\$i + 1];
    }
}
if (defined \$out_file) {
    open my \$ofh, '>', \$out_file or die \$!;
    print {\$ofh} "stub-body";
    close \$ofh;
}
open my \$fh, '>>', '$log_file' or die \$!;
print {\$fh} encode_json({ tool => 'curl', argv => \\\@ARGV, k_mode => \$k_mode }) . "\\n";
close \$fh;
print "200" if grep { \$_ eq '-w' } \@ARGV;
exit 0;
CURLSTUB
    chmod oct('0755'), "$curl_stub";

    my $orig_cwd = getcwd();
    chdir("$cwd_dir") or die "chdir failed: $!";

    {
        local $ENV{PATH}     = ".:$stub_bin";
        local $ENV{HF_TOKEN} = 'secret_canary_12345';

        # Run git_sync (clone + checkout + submodule update)
        my $dest = $tmp->child('repo-dest');
        git_sync(
            'https://example.com/org/repo.git',
            "$dest",
            rev       => 'v1.2.3',
            recursive => 1,
            capture   => 1,
        );

        # Run git_sync again on existing repo (remote check + fetch + checkout + submodule update)
        git_sync(
            'https://example.com/org/repo.git',
            "$dest",
            rev       => 'v1.2.3',
            recursive => 1,
            capture   => 1,
        );

        # Run Curl download against huggingface.co with canary HF_TOKEN
        my $cfg_dir = create_private_tempdir('stm-xt-XXXXXXXX');
        my $dl = AI::SaveTheModels::Downloader::Curl->new( cfg_dir => $cfg_dir, timeout => 30 );
        my $part = $tmp->child('hf-download.part');
        my $res  = $dl->download_file( 'https://huggingface.co/org/repo/resolve/main/a.gguf', "$part" );
        ok( $res->{ok}, 'stubbed curl download succeeded' );

        # Confirm -K auth temp file was deleted after transfer
        my @leftover = path($cfg_dir)->children;
        is( \@leftover, [], 'temporary -K auth config file unlinked after curl transfer' );
        rmdir $cfg_dir;
    }

    chdir($orig_cwd) or die "chdir back failed: $!";

    my $raw_log = $log_file->slurp_raw;
    unlike( $raw_log, qr/secret_canary_12345/, 'HF_TOKEN canary NEVER appears in invocations.jsonl argv' );
    unlike( $raw_log, qr/TROJAN_CWD/,          'Trojan ./git in CWD was NEVER executed despite PATH=.:...' );

    my @recs = map { decode_json($_) } grep { length } split /\n/, $raw_log;
    my @git_clone = grep { $_->{tool} eq 'git' && grep { $_ eq 'clone' } @{ $_->{argv} } } @recs;
    my @git_fetch = grep { $_->{tool} eq 'git' && grep { $_ eq 'fetch' } @{ $_->{argv} } } @recs;
    my @git_sub   = grep { $_->{tool} eq 'git' && grep { $_ eq 'submodule' } @{ $_->{argv} } } @recs;
    my @git_co    = grep { $_->{tool} eq 'git' && grep { $_ eq 'checkout' } @{ $_->{argv} } } @recs;
    my @curl_dl   = grep { $_->{tool} eq 'curl' && grep { $_ eq '-o' } @{ $_->{argv} } } @recs;

    ok( @git_clone >= 1, 'recorded git clone' );
    ok( ( grep { $_ eq 'protocol.allow=https' } @{ $git_clone[0]{argv} } ), 'git clone enforces -c protocol.allow=https' );
    ok( @git_fetch >= 1, 'recorded git fetch' );
    ok( ( grep { $_ eq 'protocol.allow=https' } @{ $git_fetch[0]{argv} } ), 'git fetch enforces -c protocol.allow=https' );
    ok( @git_sub >= 1,   'recorded git submodule update' );
    ok( ( grep { $_ eq 'protocol.allow=https' } @{ $git_sub[0]{argv} } ),   'git submodule enforces -c protocol.allow=https' );
    ok( @git_co >= 1,    'recorded git checkout' );
    is( $git_co[0]{argv}[-1], '--', 'git checkout terminates rev with --' );

    ok( @curl_dl >= 1, 'recorded curl download' );
    is( $curl_dl[0]{k_mode}, oct('0600'), 'curl -K auth file had mode 0600 during execution' );
};

subtest 'Loopback IO::Socket::SSL self-signed certificate rejection (verify_SSL => 1)' => sub {
    skip_all 'requires fork support' unless can_fork();
    my $has_ssl = eval { require IO::Socket::SSL; 1 };
    skip_all 'IO::Socket::SSL not available' unless $has_ssl;
    my $openssl = find_tool('openssl');
    skip_all 'openssl binary not available to generate ephemeral self-signed cert' unless $openssl;

    my $cert_file = $tmp->child('self.crt');
    my $key_file  = $tmp->child('self.key');
    my $rc = system(
        $openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', "$key_file", '-out', "$cert_file",
        '-days', '1', '-subj', '/CN=127.0.0.1',
    );
    skip_all 'failed to generate ephemeral self-signed cert' unless $rc == 0 && $cert_file->is_file;

    my $server = IO::Socket::SSL->new(
        LocalAddr     => '127.0.0.1',
        LocalPort     => 0,
        Listen        => 5,
        ReuseAddr     => 1,
        SSL_cert_file => "$cert_file",
        SSL_key_file  => "$key_file",
    );
    skip_all "cannot bind loopback TLS server: $!" unless $server;
    my $port = $server->sockport;

    my $pid = fork();
    skip_all "fork failed: $!" unless defined $pid;

    if ( $pid == 0 ) {
        local $SIG{ALRM} = sub { exit 0 };
        alarm 10;
        my $client = $server->accept;
        if ($client) {
            print {$client} "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            close $client;
        }
        close $server;
        exit 0;
    }

    close $server;

    my $http = AI::SaveTheModels::HTTP->new( retries => 1, timeout => 5, backoff_base => 0 );
    my $res  = $http->get("https://127.0.0.1:$port/");
    ok( !$res->{success}, 'self-signed loopback TLS certificate rejected by verify_SSL => 1' );
    is( $res->{status}, 599, 'HTTP::Tiny returned status 599 on TLS failure' );
    like( $res->{content}, qr/SSL|certificate|verify/i, '599 response preserves TLS verification failure diagnostic' );

    waitpid( $pid, 0 );
};

subtest 'Perl::Critic security policy checks (InputOutput::ProhibitTwoArgOpen + .perlcriticrc)' => sub {
    my $has_pc = eval { require Perl::Critic; 1 };
    skip_all 'Perl::Critic not installed' unless $has_pc;

    my $critic_twoarg = Perl::Critic->new(
        -single_policy => 'InputOutput::ProhibitTwoArgOpen',
    );
    my $critic_prof = Perl::Critic->new( -profile => '.perlcriticrc' );

    my @targets = (
        'bin/stm',
        'lib/AI/SaveTheModels/Security.pm',
        'lib/AI/SaveTheModels/Platform.pm',
        'lib/AI/SaveTheModels/HTTP.pm',
        'lib/AI/SaveTheModels/Downloader/HTTPTiny.pm',
        'lib/AI/SaveTheModels/Builder/ReleaseBinary.pm',
        'lib/AI/SaveTheModels/Builder/Command.pm',
        'lib/AI/SaveTheModels/Integrity/Manifest.pm',
        'lib/AI/SaveTheModels/Integrity/Auditor.pm',
        'lib/AI/SaveTheModels/Config/Loader.pm',
        'lib/AI/SaveTheModels/Remover.pm',
    );

    for my $f (@targets) {
        next unless -f $f;
        my @v1 = $critic_twoarg->critique($f);
        is( \@v1, [], "$f passes InputOutput::ProhibitTwoArgOpen" );
        my @v2 = $critic_prof->critique($f);
        is( \@v2, [], "$f passes .perlcriticrc" );
    }
};

done_testing;

package AI::SaveTheModels::Downloader::Curl;
# ABSTRACT: Resumable curl downloader with mode-0600 HF_TOKEN scoping and Proc::Background support

use v5.36;

# VERSION

use Moo;
use File::Basename qw(dirname);
use File::Path qw(make_path);
use IPC::Run3 qw(run3);
use Proc::Background;
use Types::Standard qw(Int Maybe Str);

use AI::SaveTheModels::Platform qw(find_tool);
use AI::SaveTheModels::Security qw(
  assert_https_url
  assert_not_symlink
  assert_safe_cmd_args
  make_hf_curl_cfg
);

with 'AI::SaveTheModels::Role::Downloader';

has explicit_path => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has curl_exe => (
    is      => 'lazy',
    isa     => Maybe [Str],
    builder => '_build_curl_exe',
);

has timeout => (
    is      => 'ro',
    isa     => Int,
    default => sub { 120 },
    coerce  => sub { my $v = int( $_[0] // 120 ); $v < 10 ? 10 : $v },
);

has cfg_dir => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

has hf_token => (
    is      => 'ro',
    isa     => Maybe [Str],
    default => sub { undef },
);

sub _build_curl_exe ($self) {
    return find_tool(
        'curl',
        ( defined $self->explicit_path ? ( explicit => $self->explicit_path ) : () ),
    );
}

sub name ($self)            { return 'curl'; }
sub supports_resume ($self) { return 1; }
sub check_available ($self) { return defined( $self->curl_exe ) ? 1 : 0; }

sub build_command ( $self, $url, $part_path, %opts ) {
    assert_https_url($url);
    assert_not_symlink($part_path);
    my $exe = $self->curl_exe
      or die "ERROR: curl binary not found.\n";

    my $timeout = $opts{timeout} // $self->timeout;
    $timeout = 10 if $timeout < 10;
    my $conn_to = $timeout < 30 ? $timeout : 30;
    my $resume  = exists $opts{resume} ? $opts{resume} : 1;

    my %cfg_opts;
    $cfg_opts{dir}   = $self->cfg_dir  if defined $self->cfg_dir;
    $cfg_opts{token} = $self->hf_token if defined $self->hf_token;
    my ( $cfg_path, @auth_args ) = make_hf_curl_cfg( $url, %cfg_opts );

    my @args = (
        '-fsSLg',
        '--proto',           '=https',
        '--proto-redir',     '=https',
        '--connect-timeout', $conn_to,
        '--speed-time',      $timeout,
        '--speed-limit',     '1024',
    );
    if ( $resume && -f $part_path && ( -s $part_path // 0 ) > 0 ) {
        push @args, ( '-C', '-' );
    }
    push @args, ( '-o', $part_path, @auth_args, '--', $url );
    assert_safe_cmd_args( $exe, @args );

    return (
        [ $exe, @args ],
        sub { unlink $cfg_path if defined $cfg_path && -e $cfg_path; },
    );
}

sub spawn_download ( $self, $url, $part_path, %opts ) {
    my $dir = dirname($part_path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;

    my ( $cmd, $cleanup ) = $self->build_command( $url, $part_path, %opts );
    my $proc = eval {
        Proc::Background->new( { die_upon_destroy => 1 }, @$cmd );
    };
    if ( !$proc || $@ ) {
        my $err = $@ || 'Proc::Background spawn failed';
        $cleanup->();
        die "ERROR: Failed to launch curl: $err\n";
    }
    return {
        proc    => $proc,
        cleanup => $cleanup,
    };
}

sub classify_exit ( $self, $wait_status, $stderr = '' ) {
    my $exit_code = ( $wait_status >> 8 );
    my $sig       = ( $wait_status & 127 );
    if ( $wait_status == 0 ) {
        return { ok => 1, exit_code => 0, reset_range => 0, error => '' };
    }
    # curl exit 33 = HTTP range error; exit 22 with 416 = Requested Range Not Satisfiable
    my $reset = ( $exit_code == 33 || ( $exit_code == 22 && $stderr =~ /\b416\b/ ) ) ? 1 : 0;
    my $err = $sig ? "terminated by signal $sig" : "curl exit $exit_code";
    $err .= ": $stderr" if length $stderr;
    return {
        ok          => 0,
        exit_code   => $exit_code || 1,
        reset_range => $reset,
        error       => $err,
    };
}

sub download_file ( $self, $url, $part_path, %opts ) {
    my $dir = dirname($part_path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;

    my ( $cmd, $cleanup ) = $self->build_command( $url, $part_path, %opts );
    my ( $out, $err ) = ( '', '' );
    my $rc;
    eval {
        run3( $cmd, \undef, \$out, \$err );
        $rc = $?;
    };
    my $eval_err = $@;
    $cleanup->();

    if ($eval_err) {
        return {
            ok          => 0,
            exit_code   => 1,
            reset_range => 0,
            error       => "$eval_err",
        };
    }

    chomp $err;
    return $self->classify_exit( $rc // 256, $err );
}

=head1 NAME

AI::SaveTheModels::Downloader::Curl - Resumable curl transport backend

=head1 DESCRIPTION

Implements L<AI::SaveTheModels::Role::Downloader> using external C<curl> with
strict HTTPS-only redirects, mode-0600 C<-K> scoped C<HF_TOKEN> configs,
HTTP Range resumption (C<-C ->), HTTP 416 / exit 33 range-reset classification,
and shell-free L<Proc::Background> spawning.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

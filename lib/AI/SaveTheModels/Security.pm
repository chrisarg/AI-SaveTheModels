package AI::SaveTheModels::Security;
# ABSTRACT: Security primitives, path containment, atomic I/O, and credential scoping

use v5.36;

# VERSION

use Exporter qw(import);
use Cwd qw(realpath);
use File::Basename qw(dirname);
use File::Path qw(make_path);
use File::Spec;
use File::Temp qw(tempfile tempdir);
use Time::HiRes qw(time);

our @EXPORT_OK = qw(
  sanitize_print
  compile_regex
  is_https_url
  assert_https_url
  is_hf_url
  safe_repo
  safe_name
  safe_filename
  assert_safe_arg
  assert_safe_cmd_args
  rel_to_local
  assert_not_symlink
  file_size_nosymlink
  atomic_replace
  atomic_write_raw
  make_hf_curl_cfg
  create_private_tempdir
  validate_host
  validate_port
  perl_sq
  yaml_escape
  uri_escape_path
  url_encode
  make_id
);

my $IS_WIN = ( $^O eq 'MSWin32' ) ? 1 : 0;

sub sanitize_print ($s = '') {
    $s //= '';
    $s =~ s/[\x00-\x1f\x7f]//g;
    return $s;
}

sub compile_regex ( $label, $pat ) {
    return unless defined $pat && length $pat;
    die "ERROR: $label regex exceeds 512 characters.\n" if length($pat) > 512;
    local $@;
    my $qr = eval { qr/$pat/ }
      or die "ERROR: Invalid $label regex '" . sanitize_print($pat) . "': $@";
    return $qr;
}

sub is_https_url ($url) {
    return defined($url) && !ref($url) && $url =~ m{\Ahttps://[^\s\x00-\x1f\x7f]+\z}i ? 1 : 0;
}

sub assert_https_url ( $url, $label = 'URL' ) {
    die "ERROR: Refusing non-HTTPS $label: '" . sanitize_print( $url // '' ) . "'\n"
      unless is_https_url($url);
    return $url;
}

sub is_hf_url ($url) {
    return defined($url)
      && !ref($url)
      && $url =~ m{\Ahttps://huggingface\.co(?:/|\z)}i ? 1 : 0;
}

sub safe_repo ($repo) {
    return 0 unless defined $repo && !ref($repo);
    return 0 unless $repo =~ m{\A([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)\z};
    my ( $org, $name ) = ( $1, $2 );
    return 0 if $org =~ /\A\.{1,2}\z/ || $name =~ /\A\.{1,2}\z/;
    return 1;
}

sub safe_name ( $val, $label = 'identifier' ) {
    die "ERROR: Unsafe $label: '" . sanitize_print( $val // '' ) . "'\n"
      unless defined $val
      && !ref($val)
      && $val =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/
      && $val !~ /\A\.{1,2}\z/;
    return $val;
}

sub safe_filename ( $val, $label = 'filename' ) {
    die "ERROR: Unsafe $label: '" . sanitize_print( $val // '' ) . "'\n"
      if !defined($val)
      || ref($val)
      || !length($val)
      || $val eq '.'
      || $val eq '..'
      || $val =~ m{[\\/\x00-\x1f\x7f]}
      || $val =~ /\A[A-Za-z]:/;
    return $val;
}

sub assert_safe_arg ( $val, $label = 'argument' ) {
    die "ERROR: Unsafe $label: '" . sanitize_print( $val // '' ) . "'\n"
      if !defined($val)
      || ref($val)
      || !length($val)
      || $val =~ /[\x00\r\n]/
      || $val =~ /\A-/;
    return $val;
}

sub assert_safe_cmd_args (@args) {
    for my $a (@args) {
        die "ERROR: Unsafe command argument (undef, ref, or NUL/CR/LF)\n"
          if !defined($a) || ref($a) || $a =~ /[\x00\r\n]/;
    }
    return @args;
}

sub assert_not_symlink ($path) {
    die "ERROR: Refusing symlink '$path'\n" if defined $path && -l $path;
    return $path;
}

sub file_size_nosymlink ($path) {
    return ( defined($path) && !-l $path && -f $path ) ? ( -s _ // 0 ) : undef;
}

sub rel_to_local ( $base, $rel ) {
    die "ERROR: Unsafe relative path from remote API: '"
      . sanitize_print( $rel // '' ) . "'\n"
      if !defined($rel)
      || ref($rel)
      || !length($rel)
      || $rel =~ /[\x00-\x1f\x7f]/
      || $rel =~ /\A[A-Za-z]:/
      || $rel =~ m{\A[\\/]}
      || $rel =~ m{[\\/]\z};

    my @segs = split m{[\\/]}, $rel, -1;
    for my $s (@segs) {
        die "ERROR: Path traversal segment in remote path: '"
          . sanitize_print($rel) . "'\n"
          if !length($s) || $s eq '.' || $s eq '..';
    }

    my $cur = $base;
    for my $s (@segs) {
        $cur = File::Spec->catfile( $cur, $s );
        die "ERROR: Refusing symlink component '$cur'\n" if -l $cur;
    }

    if ( defined($base) && -d $base ) {
        my $real_base = realpath($base);
        if ( defined $real_base ) {
            my $check = $cur;
            while ( !-e $check ) {
                my $parent = dirname($check);
                last if $parent eq $check;
                $check = $parent;
            }
            my $real_check = realpath($check);
            if ( defined $real_check ) {
                my ( $cb, $cc ) = ( $real_base, $real_check );
                if ($IS_WIN) {
                    for ( $cb, $cc ) {
                        s{\\}{/}g;
                        s{\A//\?/unc/}{//}i;
                        s{\A//\?/}{};
                        s{([^:])/+\z}{$1};
                        $_ = lc($_);
                    }
                }
                else {
                    s{(.)/+\z}{$1} for ( $cb, $cc );
                }
                my $pfx = ( $cb =~ m{/\z} ) ? $cb : "$cb/";
                die "ERROR: Resolved path escapes '$base'\n"
                  unless $cc eq $cb || index( $cc, $pfx ) == 0;
            }
        }
    }
    return $cur;
}

sub atomic_replace ( $src, $dst ) {
    return 0 if !defined($src) || !defined($dst) || -l $dst;
    return 1 if rename( $src, $dst );

    if ( $IS_WIN && -e $dst ) {
        my $win_ok = eval {
            require Win32API::File;
            Win32API::File::MoveFileEx(
                $src, $dst, Win32API::File::MOVEFILE_REPLACE_EXISTING()
            );
        };
        return 1 if $win_ok;

        my $bak = "$dst.bak.$$." . int( time() * 1_000_000 );
        if ( rename( $dst, $bak ) ) {
            if ( rename( $src, $dst ) ) {
                unlink $bak;
                return 1;
            }
            rename( $bak, $dst );
        }
    }
    return 0;
}

sub atomic_write_raw ( $path, $content, %opts ) {
    assert_not_symlink($path);
    my $dir = dirname($path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;

    my ( $tfh, $tmp ) = tempfile( '.stm.tmp.XXXXXXXX', DIR => $dir, UNLINK => 0 );
    binmode $tfh;
    my $wrote  = print {$tfh} $content;
    my $closed = close $tfh;

    if ( defined $opts{mode} && !$IS_WIN ) {
        chmod $opts{mode}, $tmp;
    }

    if ( !$wrote || !$closed || !atomic_replace( $tmp, $path ) ) {
        unlink $tmp;
        die "ERROR: Cannot finalize '$path': $!\n";
    }
    return $path;
}

sub create_private_tempdir ( $prefix = 'stm-cfg-XXXXXXXX' ) {
    my $dir = tempdir( $prefix, TMPDIR => 1, CLEANUP => 0 );
    chmod 0700, $dir unless $IS_WIN;
    return $dir;
}

sub make_hf_curl_cfg ( $url, %opts ) {
    my $tok = exists $opts{token} ? $opts{token} : $ENV{HF_TOKEN};
    return ( undef, () )
      unless is_hf_url($url) && defined($tok) && length($tok);

    die "ERROR: HF_TOKEN contains invalid control characters.\n"
      if $tok =~ /[\x00\r\n]/;

    my $escaped = $tok;
    $escaped =~ s/([\\"])/\\$1/g;

    my $cfg_dir = $opts{dir};
    my @loc =
        ( defined $cfg_dir && !-l $cfg_dir && -d $cfg_dir )
      ? ( DIR => $cfg_dir )
      : ( TMPDIR => 1 );

    my ( $fh, $path ) = tempfile( '.hf_curl.XXXXXXXX', @loc, UNLINK => 0 );
    chmod 0600, $path unless $IS_WIN;
    binmode $fh;
    my $ok = ( print {$fh} qq{header = "Authorization: Bearer $escaped"\n} ) && close $fh;
    if ( !$ok ) {
        unlink $path;
        die "ERROR: Cannot write temporary curl auth config: $!\n";
    }
    return ( $path, '-K', $path );
}

sub validate_host ($host) {
    $host = ( defined $host && length $host ) ? $host : '127.0.0.1';
    die "ERROR: Invalid HOST '" . sanitize_print($host) . "'\n"
      if ref($host) || $host =~ /[\s\x00-\x1f\x7f]/ || $host =~ /\A-/;
    return $host;
}

sub validate_port ($port) {
    $port = ( defined $port && length $port ) ? $port : 8080;
    die "ERROR: Invalid PORT '" . sanitize_print($port) . "' (expected 1-65535)\n"
      unless !ref($port) && $port =~ /\A\d+\z/ && $port >= 1 && $port <= 65535;
    return int($port);
}

sub perl_sq ( $s = '' ) {
    $s //= '';
    $s =~ s/([\\'])/\\$1/g;
    return "'$s'";
}

sub yaml_escape ( $v = '' ) {
    $v //= '';
    my %esc = (
        '\\' => '\\\\',
        '"'  => '\\"',
        "\r" => '\\r',
        "\n" => '\\n',
        "\t" => '\\t',
    );
    $v =~ s/([\\"\r\n\t])/$esc{$1}/g;
    $v =~ s/[\x00-\x1f\x7f]//g;
    return qq{"$v"};
}

sub uri_escape_path ( $path = '' ) {
    $path //= '';
    return join '/', map {
        my $seg = $_;
        $seg =~ s/([^A-Za-z0-9\-_.~])/sprintf('%%%02X', ord($1))/ge;
        $seg;
    } split m{/}, $path, -1;
}

sub url_encode ( $str = '' ) {
    $str //= '';
    $str =~ s/([^A-Za-z0-9\-_.~:])/sprintf('%%%02X', ord($1))/ge;
    return $str;
}

sub make_id ( $repo = '' ) {
    my $id = lc( $repo // '' );
    $id =~ s{\A[^/]+/}{};
    $id =~ s{[^a-z0-9._-]+}{-}g;
    $id =~ s{\A[.-]+|-+\z}{}g;
    $id = 'model' if !length($id) || $id eq '.' || $id eq '..';
    return $id;
}

=head1 NAME

AI::SaveTheModels::Security - Defense-in-depth security primitives for AI::SaveTheModels

=head1 DESCRIPTION

Provides validated path containment (L</rel_to_local>), symlink refusal,
atomic file writes, HTTPS-only and Hugging Face origin-scoped credential
helpers (mode-0600 C<curl -K> config files), terminal/YAML sanitization, and
host/port validation.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

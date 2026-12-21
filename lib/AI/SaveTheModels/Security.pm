package AI::SaveTheModels::Security;
# ABSTRACT: Security primitives, path containment, atomic I/O, and credential scoping

use v5.36;

# VERSION

use Exporter qw(import);
use Cwd qw(realpath);
use Errno qw(ELOOP EMLINK);
use Fcntl qw(O_RDONLY O_WRONLY O_CREAT O_TRUNC O_APPEND O_EXCL);
use File::Basename qw(dirname);
use File::Path qw(make_path);
use File::Spec;
use File::Temp qw(tempfile tempdir);
use Text::ParseWords qw(shellwords);
use Time::HiRes qw(time);

our @EXPORT_OK = qw(
  sanitize_print
  has_bidi_or_c1
  is_unsafe_win_segment
  compile_regex
  is_https_url
  assert_https_url
  is_hf_url
  safe_repo
  safe_name
  safe_filename
  assert_safe_arg
  assert_safe_cmd_args
  parse_model_flags
  rel_to_local
  assert_not_symlink
  sysopen_nosymlink_ro
  sysopen_nosymlink_wo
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

# Security invariant (SEC-07): Block Windows reserved DOS device names (including
# superscript COM/LPT variants) with or without extensions across all platforms.
my $WIN_RESERVED_RE =
  qr/\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)(?:[1-9]|\x{00b9}|\x{00b2}|\x{00b3}))(?:\..*|\z)/ia;
my $WIN_RESERVED_RAW_RE =
  qr/\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)(?:[1-9]|[\xb9\xb2\xb3]|\xc2[\xb9\xb2\xb3]))(?:\..*|\z)/ia;

# Security invariant (SEC-11): Use O_NOFOLLOW atomically where the OS supports it.
my $O_NOFOLLOW = eval { Fcntl::O_NOFOLLOW() } // 0;

sub has_bidi_or_c1 ($s = '') {
    return 0 if !defined($s) || ref($s);
    # Security invariant (SEC-15): Distinguish decoded UTF-8 character strings, valid raw
    # UTF-8 byte sequences, and single-byte Latin-1 scalars so valid UTF-8 continuation bytes
    # are preserved while C1 controls (U+0080-U+009F) and Bidi overrides are always caught.
    if ( utf8::is_utf8($s) ) {
        return $s =~ /[\x{0080}-\x{009f}\x{200e}\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}]/ ? 1 : 0;
    }
    return 1 if $s =~ /(?:\xc2[\x80-\x9f]|\xe2\x80[\x8e\x8f\xaa-\xae]|\xe2\x81[\xa6-\xa9])/;
    my $copy = $s;
    return 0 if utf8::decode($copy);
    return $s =~ /[\x80-\x9f]/ ? 1 : 0;
}

sub is_unsafe_win_segment ($seg) {
    return 1 if !defined($seg) || ref($seg) || !length($seg);
    # Security invariant (SEC-07): Reject NTFS ADS/drive colons, Win32 trailing
    # dot/space aliasing, Win32 wildcard/illegal chars, and reserved device names.
    return 1 if index( $seg, ':' ) >= 0;
    return 1 if $seg =~ /[ .]\z/;
    return 1 if $seg =~ /[<>|"?*]/;
    if ( utf8::is_utf8($seg) ) {
        return 1 if $seg =~ $WIN_RESERVED_RE;
    }
    else {
        return 1 if $seg =~ $WIN_RESERVED_RAW_RE;
    }
    return 0;
}

sub sanitize_print ($s = '') {
    $s //= '';
    # Security invariant (SEC-15): Strip ASCII C0/DEL, C1 controls (U+0080-U+009F),
    # and Unicode Bidi overrides/isolates in a UTF-8-aware manner without corrupting valid UTF-8.
    if ( utf8::is_utf8($s) ) {
        $s =~ s/[\x00-\x1f\x7f\x{0080}-\x{009f}\x{200e}\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}]//g;
    }
    else {
        $s =~ s/[\x00-\x1f\x7f]//g;
        $s =~ s/(?:\xc2[\x80-\x9f]|\xe2\x80[\x8e\x8f\xaa-\xae]|\xe2\x81[\xa6-\xa9])//g;
        my $copy = $s;
        if ( !utf8::decode($copy) ) {
            $s =~ s/((?:[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}))|[\x80-\x9f]/defined($1) ? $1 : ''/ge;
        }
    }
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
    return 0 unless $repo =~ m{\A([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)\z}a;
    my ( $org, $name ) = ( $1, $2 );
    return 0 if $org =~ /\A\.{1,2}\z/ || $name =~ /\A\.{1,2}\z/;
    return 0 if is_unsafe_win_segment($org) || is_unsafe_win_segment($name);
    return 1;
}

sub safe_name ( $val, $label = 'identifier' ) {
    die "ERROR: Unsafe $label: '" . sanitize_print( $val // '' ) . "'\n"
      unless defined $val
      && !ref($val)
      && $val =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/a
      && $val !~ /\A\.{1,2}\z/
      && !is_unsafe_win_segment($val);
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
      || $val =~ /\A[A-Za-z]:/
      || has_bidi_or_c1($val)
      || is_unsafe_win_segment($val);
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

sub parse_model_flags ( $raw, %opts ) {
    return () if !defined($raw) || $raw !~ /\S/;
    die "ERROR: Invalid model flags value.\n" if ref($raw);

    # Security invariant (SEC-13): Tokenize via shellwords before any {host}/{port}
    # substitution and fail closed on unbalanced quotes rather than silently dropping flags.
    my @tokens = shellwords($raw);
    if ( !@tokens ) {
        die "ERROR: Unbalanced quotes in model flags: '" . sanitize_print($raw) . "'\n";
    }
    assert_safe_cmd_args(@tokens);

    if ( $opts{forbid_bind_flags} ) {
        # Security invariant (SEC-13): Prevent shared catalog flags from overriding
        # the default 127.0.0.1:8080 bind address without explicit CLI/env consent.
        for my $tok (@tokens) {
            if ( $tok =~ /\A--(?:host|port)(?:=|\z)/ ) {
                die "ERROR: Refusing network bind flag '"
                  . sanitize_print($tok)
                  . "' in model flags; use --host/--port or HOST/PORT instead.\n";
            }
        }
    }

    if ( ref( $opts{vars} ) eq 'HASH' ) {
        my $vars = $opts{vars};
        for my $tok (@tokens) {
            $tok =~ s/\{(host|port)\}/defined($vars->{$1}) ? $vars->{$1} : "{$1}"/ge;
        }
        assert_safe_cmd_args(@tokens);
    }

    return @tokens;
}

sub assert_not_symlink ($path) {
    die "ERROR: Refusing symlink '$path'\n" if defined $path && -l $path;
    return $path;
}

sub _is_eloop ($errno) {
    return 0 unless defined $errno;
    return 1 if $errno == ELOOP;
    my $emlink = eval { EMLINK() };
    return 1 if defined($emlink) && $errno == $emlink;
    return 0;
}

sub sysopen_nosymlink_ro ($path) {
    die "ERROR: Missing file path\n" unless defined($path) && !ref($path) && length($path);
    assert_not_symlink($path);

    # Security invariant (SEC-11): Open atomically with O_NOFOLLOW to close check-then-open
    # symlink races and verify the opened descriptor refers to a regular file.
    my $fh;
    if ( !sysopen( $fh, $path, O_RDONLY | $O_NOFOLLOW ) ) {
        my $err = $!;
        die "ERROR: Refusing symlink '$path'\n" if _is_eloop($err);
        die "ERROR: Cannot open '$path': $err\n";
    }
    if ( !-f $fh ) {
        close $fh;
        die "ERROR: Refusing non-regular file '$path'\n";
    }
    binmode( $fh, ':raw' );
    return $fh;
}

sub sysopen_nosymlink_wo ( $path, %opts ) {
    die "ERROR: Missing file path\n" unless defined($path) && !ref($path) && length($path);
    assert_not_symlink($path);

    # Security invariant (SEC-11): Open write targets atomically with O_NOFOLLOW (and optional
    # O_EXCL/O_APPEND/O_TRUNC), verifying the opened descriptor is a regular file.
    my $flags = O_WRONLY | O_CREAT | $O_NOFOLLOW;
    if ( $opts{excl} ) {
        $flags |= O_EXCL;
    }
    elsif ( $opts{append} ) {
        $flags |= O_APPEND;
    }
    else {
        $flags |= O_TRUNC;
    }
    my $perm = defined( $opts{mode} ) ? $opts{mode} : oct('0666');

    my $fh;
    if ( !sysopen( $fh, $path, $flags, $perm ) ) {
        my $err = $!;
        die "ERROR: Refusing symlink '$path'\n" if _is_eloop($err);
        die "ERROR: Cannot open '$path': $err\n";
    }
    if ( !-f $fh ) {
        close $fh;
        die "ERROR: Refusing non-regular file '$path'\n";
    }
    if ( defined( $opts{mode} ) && !$IS_WIN ) {
        chmod $opts{mode}, $fh;
    }
    binmode( $fh, ':raw' );
    return $fh;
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
      || has_bidi_or_c1($rel)
      || $rel =~ /\A[A-Za-z]:/
      || $rel =~ m{\A[\\/]}
      || $rel =~ m{[\\/]\z};

    my @segs = split m{[\\/]}, $rel, -1;
    for my $s (@segs) {
        die "ERROR: Path traversal segment in remote path: '"
          . sanitize_print($rel) . "'\n"
          if !length($s) || $s eq '.' || $s eq '..' || is_unsafe_win_segment($s);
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
    # Security invariant (SEC-11): Apply permissions via fchmod on the open handle
    # before closing to eliminate pathname-based chmod races.
    if ( defined $opts{mode} && !$IS_WIN ) {
        chmod $opts{mode}, $tfh;
    }
    my $wrote  = print {$tfh} $content;
    my $closed = close $tfh;

    if ( !$wrote || !$closed || !atomic_replace( $tmp, $path ) ) {
        unlink $tmp;
        die "ERROR: Cannot finalize '$path': $!\n";
    }
    return $path;
}

sub create_private_tempdir ( $prefix = 'stm-cfg-XXXXXXXX' ) {
    my $dir = tempdir( $prefix, TMPDIR => 1, CLEANUP => 0 );
    chmod oct('0700'), $dir unless $IS_WIN;
    return $dir;
}

sub make_hf_curl_cfg ( $url, %opts ) {
    my $tok = exists $opts{token} ? $opts{token} : $ENV{HF_TOKEN};
    return ( undef, () )
      unless is_hf_url($url) && defined($tok) && length($tok);

    # Security invariant (SEC-17): Reject all ASCII control bytes in Bearer tokens.
    die "ERROR: HF_TOKEN contains invalid control characters.\n"
      if $tok =~ /[\x00-\x1f\x7f]/;

    my $escaped = $tok;
    $escaped =~ s/([\\"])/\\$1/g;

    my $cfg_dir = $opts{dir};
    my @loc =
        ( defined $cfg_dir && !-l $cfg_dir && -d $cfg_dir )
      ? ( DIR => $cfg_dir )
      : ( TMPDIR => 1 );

    my ( $fh, $path ) = tempfile( '.hf_curl.XXXXXXXX', @loc, UNLINK => 0 );
    # Security invariant (SEC-11): Enforce 0600 on the open descriptor via fchmod
    # before writing plaintext Bearer credentials.
    chmod oct('0600'), $fh unless $IS_WIN;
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
      if ref($host) || $host =~ /[\s\x00-\x1f\x7f]/ || has_bidi_or_c1($host) || $host =~ /\A-/;
    return $host;
}

sub validate_port ($port) {
    $port = ( defined $port && length $port ) ? $port : 8080;
    # Security invariant (SEC-16): Match strictly ASCII digits [0-9] so non-ASCII
    # Unicode digits (e.g. U+0660) cannot bypass port bounds validation.
    die "ERROR: Invalid PORT '" . sanitize_print($port) . "' (expected 1-65535)\n"
      unless !ref($port) && $port =~ /\A[0-9]+\z/ && $port >= 1 && $port <= 65535;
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

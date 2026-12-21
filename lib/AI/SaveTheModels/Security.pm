package AI::SaveTheModels::Security;
# ABSTRACT: Security primitives, path containment, atomic I/O, and credential scoping

use v5.36;

# VERSION

use Exporter       qw(import);
use Cwd            qw(realpath);
use Errno          qw(ELOOP EMLINK);
use Fcntl          qw(O_RDONLY O_WRONLY O_CREAT O_TRUNC O_APPEND O_EXCL);
use File::Basename qw(dirname);
use File::Path     qw(make_path);
use File::Spec;
use File::Temp       qw(tempfile tempdir);
use Text::ParseWords qw(shellwords);
use Time::HiRes      qw(time);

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
my $WIN_RESERVED_RE
  = qr/\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)(?:[1-9]|\x{00b9}|\x{00b2}|\x{00b3}))(?:\..*|\z)/ia;
my $WIN_RESERVED_RAW_RE
  = qr/\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)(?:[1-9]|[\xb9\xb2\xb3]|\xc2[\xb9\xb2\xb3]))(?:\..*|\z)/ia;

# Security invariant (SEC-11): Use O_NOFOLLOW atomically where the OS supports it.
my $O_NOFOLLOW = eval { Fcntl::O_NOFOLLOW() } // 0;

=for security
Defense-in-depth trust boundaries implemented here include: atomic `O_NOFOLLOW`
plus `-f $fh` regular-file verification in `sysopen_nosymlink_ro`/`_wo` to
close symlink check-then-open races; `fchmod 0600` on the open descriptor
before writing `HF_TOKEN` into `curl -K` config files (and rejecting all ASCII
control bytes); `shellwords` tokenization in `parse_model_flags` prior to
`{host}`/`{port}` substitution (failing closed on unbalanced quotes and
optionally banning `--host`/`--port`); three-mode C1/Bidi detection and
stripping in `has_bidi_or_c1`/`sanitize_print` so valid UTF-8 continuation
bytes (`0x80`-`0xBF`) are never corrupted; and ASCII-only `[0-9]` validation
for ports and `/a` regexes for identifiers and slugs.

=cut

=for portability
Cross-platform filesystem hardening rejects Windows-unsafe path segments on
POSIX as well as `MSWin32` (`is_unsafe_win_segment`): NTFS ADS/drive colons,
trailing spaces or dots, Win32 wildcard/illegal characters, and DOS reserved
device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM1`-`9`,
`LPT1`-`9`, including superscript 1/2/3 variants in both character and raw
UTF-8 byte forms). In `rel_to_local`, Windows `\\?\` and `\\?\UNC\` extended
prefixes are normalized before containment comparison. `atomic_replace` tries
`rename()`, then on Windows falls back to `Win32API::File::MoveFileEx` with
`MOVEFILE_REPLACE_EXISTING` and finally a timestamped `.bak` swap. BSD
`EMLINK` is checked alongside `ELOOP` because FreeBSD/macOS can report
`EMLINK` when `O_NOFOLLOW` encounters a symlink.

=cut

#-----------------------------------------------------------------------------
# Purpose : Detect Unicode C1 controls (U+0080-U+009F) and Bidi override or
#           isolate characters across decoded UTF-8, raw UTF-8, and Latin-1.
# Args    : $s - String scalar to inspect (defaults to '').
# Returns : 1 if a C1 control or Bidi override/isolate is found; 0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub has_bidi_or_c1 ( $s = '' ) {
    return 0 if !defined($s) || ref($s);
    # Security invariant (SEC-15): Distinguish decoded UTF-8 character strings, valid raw
    # UTF-8 byte sequences, and single-byte Latin-1 scalars so valid UTF-8 continuation bytes
    # are preserved while C1 controls (U+0080-U+009F) and Bidi overrides are always caught.
    if ( utf8::is_utf8($s) ) {
        return $s =~ /[\x{0080}-\x{009f}\x{200e}\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}]/
          ? 1
          : 0;
    }
    return 1 if $s =~ /(?:\xc2[\x80-\x9f]|\xe2\x80[\x8e\x8f\xaa-\xae]|\xe2\x81[\xa6-\xa9])/;
    my $copy = $s;
    return 0 if utf8::decode($copy);    # Valid raw UTF-8 without C1/Bidi bytes above
    return $s =~ /[\x80-\x9f]/ ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Check whether a single path segment is unsafe on Windows (and thus
#           rejected cross-platform to protect portable exports and archives).
# Args    : $seg - Leaf directory or filename segment.
# Returns : 1 if undefined, ref, empty, contains ':', ends in '.' or ' ',
#           contains Win32 illegal/wildcard chars, or matches a DOS device name;
#           0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Strip ASCII C0/DEL, C1 controls (U+0080-U+009F), and Unicode Bidi
#           overrides/isolates so untrusted strings are safe to print to TTYs.
# Args    : $s - Input string (defaults to ''; undef treated as '').
# Returns : Sanitized copy of $s with valid UTF-8 sequences intact.
# Throws  : None.
#-----------------------------------------------------------------------------
sub sanitize_print ( $s = '' ) {
    $s //= '';
    # Security invariant (SEC-15): Strip ASCII C0/DEL, C1 controls (U+0080-U+009F),
    # and Unicode Bidi overrides/isolates in a UTF-8-aware manner without corrupting valid UTF-8.
    if ( utf8::is_utf8($s) ) {
        $s
          =~ s/[\x00-\x1f\x7f\x{0080}-\x{009f}\x{200e}\x{200f}\x{202a}-\x{202e}\x{2066}-\x{2069}]//g;
    }
    else {
        $s =~ s/[\x00-\x1f\x7f]//g;
        $s =~ s/(?:\xc2[\x80-\x9f]|\xe2\x80[\x8e\x8f\xaa-\xae]|\xe2\x81[\xa6-\xa9])//g;
        my $copy = $s;
        # For mixed/invalid raw byte strings, skip valid multibyte UTF-8 runs via $1.
        if ( !utf8::decode($copy) ) {
            $s
              =~ s/((?:[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}))|[\x80-\x9f]/defined($1) ? $1 : ''/ge;
        }
    }
    return $s;
}

#-----------------------------------------------------------------------------
# Purpose : Compile a user-supplied regular expression with a 512-char length
#           cap and clean error reporting.
# Args    : $label - Human-readable pattern label for error messages.
#           $pat   - Regex pattern string (undef/empty returns undef).
# Returns : Compiled qr// regex, or undef if $pat is undefined or empty.
# Throws  : Dies if $pat exceeds 512 chars or fails to compile.
#-----------------------------------------------------------------------------
sub compile_regex ( $label, $pat ) {
    return unless defined $pat && length $pat;
    die "ERROR: $label regex exceeds 512 characters.\n" if length($pat) > 512;
    local $@;
    my $qr = eval {qr/$pat/}
      or die "ERROR: Invalid $label regex '" . sanitize_print($pat) . "': $@";
    return $qr;
}

#-----------------------------------------------------------------------------
# Purpose : Return 1 if $url uses https:// with no whitespace or control bytes.
# Args    : $url - Candidate URL scalar.
# Returns : 1 if valid https:// URL; 0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_https_url ($url) {
    return defined($url) && !ref($url) && $url =~ m{\Ahttps://[^\s\x00-\x1f\x7f]+\z}i ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Assert that $url is a valid https:// URL.
# Args    : $url   - Candidate URL scalar.
#           $label - Optional label for error messages (default 'URL').
# Returns : $url unchanged when valid.
# Throws  : Dies with sanitized error message if is_https_url($url) is false.
#-----------------------------------------------------------------------------
sub assert_https_url ( $url, $label = 'URL' ) {
    die "ERROR: Refusing non-HTTPS $label: '" . sanitize_print( $url // '' ) . "'\n"
      unless is_https_url($url);
    return $url;
}

#-----------------------------------------------------------------------------
# Purpose : Return 1 if $url targets the https://huggingface.co origin.
# Args    : $url - Candidate URL scalar.
# Returns : 1 if matched (case-insensitive origin, slash or end); 0 else.
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_hf_url ($url) {
    return
         defined($url)
      && !ref($url)
      && $url =~ m{\Ahttps://huggingface\.co(?:/|\z)}i ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Validate a two-segment ASCII org/name repository slug without dot
#           traversal or Windows-unsafe segments.
# Args    : $repo - Repository slug candidate.
# Returns : 1 if safe; 0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub safe_repo ($repo) {
    return 0 unless defined $repo && !ref($repo);
    return 0 unless $repo =~ m{\A([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)\z}a;
    my ( $org, $name ) = ( $1, $2 );
    return 0 if $org =~ /\A\.{1,2}\z/       || $name =~ /\A\.{1,2}\z/;
    return 0 if is_unsafe_win_segment($org) || is_unsafe_win_segment($name);
    return 1;
}

#-----------------------------------------------------------------------------
# Purpose : Validate an ASCII identifier starting with alphanumeric chars and
#           free of Windows-unsafe segments.
# Args    : $val   - Identifier string to validate.
#           $label - Optional label for error messages (default 'identifier').
# Returns : $val unchanged when valid.
# Throws  : Dies with sanitized message if validation fails.
#-----------------------------------------------------------------------------
sub safe_name ( $val, $label = 'identifier' ) {
    die "ERROR: Unsafe $label: '" . sanitize_print( $val // '' ) . "'\n"
      unless defined $val
      && !ref($val)
      && $val =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/a
      && $val !~ /\A\.{1,2}\z/
      && !is_unsafe_win_segment($val);
    return $val;
}

#-----------------------------------------------------------------------------
# Purpose : Validate a single leaf filename (allowing interior spaces) against
#           separators, drive prefixes, control/Bidi chars, and Win32 hazards.
# Args    : $val   - Filename string to validate.
#           $label - Optional label for error messages (default 'filename').
# Returns : $val unchanged when valid.
# Throws  : Dies with sanitized message if validation fails.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Assert a single CLI positional argument is non-empty, free of
#           NUL/CR/LF, and does not start with '-' (option-injection guard).
# Args    : $val   - Argument string to validate.
#           $label - Optional label for error messages (default 'argument').
# Returns : $val unchanged when valid.
# Throws  : Dies with sanitized message if validation fails.
#-----------------------------------------------------------------------------
sub assert_safe_arg ( $val, $label = 'argument' ) {
    die "ERROR: Unsafe $label: '" . sanitize_print( $val // '' ) . "'\n"
      if !defined($val)
      || ref($val)
      || !length($val)
      || $val =~ /[\x00\r\n]/
      || $val =~ /\A-/;
    return $val;
}

#-----------------------------------------------------------------------------
# Purpose : Assert every element of an argv list is a defined non-reference
#           scalar free of NUL, CR, and LF bytes.
# Args    : @args - Argument list to check.
# Returns : @args unchanged when valid.
# Throws  : Dies if any element is undef, a ref, or contains NUL/CR/LF.
#-----------------------------------------------------------------------------
sub assert_safe_cmd_args (@args) {
    for my $a (@args) {
        die "ERROR: Unsafe command argument (undef, ref, or NUL/CR/LF)\n"
          if !defined($a) || ref($a) || $a =~ /[\x00\r\n]/;
    }
    return @args;
}

#-----------------------------------------------------------------------------
# Purpose : Tokenize catalog model flags safely with shellwords(), optionally
#           forbid network bind flags (--host/--port), and expand {host}/{port}
#           placeholders post-tokenization.
# Args    : $raw  - Raw flag string from catalog or config (undef/blank -> ()).
#           %opts - Optional named arguments:
#                   forbid_bind_flags => Bool (reject --host/--port tokens)
#                   vars              => HashRef ({ host => ..., port => ... })
# Returns : List of validated argv tokens.
# Throws  : Dies on ref input, unbalanced quotes, forbidden bind flags, or
#           unsafe NUL/CR/LF characters before or after substitution.
#-----------------------------------------------------------------------------
sub parse_model_flags ( $raw, %opts ) {
    return ()                                 if !defined($raw) || $raw !~ /\S/;
    die "ERROR: Invalid model flags value.\n" if ref($raw);

    # Phase 1: Tokenize before substitution and fail closed on unbalanced quotes.
    # Security invariant (SEC-13): Tokenize via shellwords before any {host}/{port}
    # substitution and fail closed on unbalanced quotes rather than silently dropping flags.
    my @tokens = shellwords($raw);
    if ( !@tokens ) {
        die "ERROR: Unbalanced quotes in model flags: '" . sanitize_print($raw) . "'\n";
    }
    assert_safe_cmd_args(@tokens);

    # Phase 2: Reject shared catalog --host/--port overrides when forbidden.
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

    # Phase 3: Expand {host}/{port} placeholders inside already-split tokens.
    if ( ref( $opts{vars} ) eq 'HASH' ) {
        my $vars = $opts{vars};
        for my $tok (@tokens) {
            $tok =~ s/\{(host|port)\}/defined($vars->{$1}) ? $vars->{$1} : "{$1}"/ge;
        }
        assert_safe_cmd_args(@tokens);
    }

    return @tokens;
}

#-----------------------------------------------------------------------------
# Purpose : Refuse a path that is currently a symbolic link.
# Args    : $path - Path to check via lstat (-l).
# Returns : $path unchanged if not a symlink.
# Throws  : Dies if defined($path) and -l $path.
#-----------------------------------------------------------------------------
sub assert_not_symlink ($path) {
    die "ERROR: Refusing symlink '$path'\n" if defined $path && -l $path;
    return $path;
}

# Return 1 if $errno indicates symlink refusal (ELOOP, or EMLINK on BSD/macOS).
sub _is_eloop ($errno) {
    return 0 unless defined $errno;
    return 1 if $errno == ELOOP;
    my $emlink = eval { EMLINK() };    # FreeBSD/macOS may report EMLINK on O_NOFOLLOW
    return 1 if defined($emlink) && $errno == $emlink;
    return 0;
}

#-----------------------------------------------------------------------------
# Purpose : Open an existing regular file read-only in :raw mode without
#           following symlinks (atomic O_NOFOLLOW + fstat -f check).
# Args    : $path - Path to open.
# Returns : Open binary lexical filehandle.
# Throws  : Dies on missing/invalid path, symlink, non-regular file, or open error.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Open or create a regular file write-only in :raw mode without
#           following symlinks (atomic O_NOFOLLOW + fstat -f + optional fchmod).
# Args    : $path - Destination file path.
#           %opts - Optional named arguments:
#                   excl   => Bool (add O_EXCL; takes precedence)
#                   append => Bool (add O_APPEND instead of O_TRUNC)
#                   mode   => Octal permission mode (default 0666; fchmod on POSIX)
# Returns : Open binary lexical filehandle.
# Throws  : Dies on missing/invalid path, symlink, non-regular file, or open error.
#-----------------------------------------------------------------------------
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

# Return byte size of regular non-symlink $path, or undef otherwise.
sub file_size_nosymlink ($path) {
    return ( defined($path) && !-l $path && -f $path )
      ? ( -s _ // 0 )
      : undef;    # `_` reuses -f stat buffer
}

#-----------------------------------------------------------------------------
# Purpose : Resolve a remote relative path beneath $base while rejecting
#           traversal, control/Bidi chars, Windows hazards, symlinks, and
#           canonical realpath escapes.
# Args    : $base - Trusted local base directory.
#           $rel  - Untrusted relative path string (POSIX or backslash slashes).
# Returns : Joined local path verified to remain inside $base.
# Throws  : Dies on unsafe characters, empty/dot/.. segments, symlink
#           components, or resolved realpath escaping $base.
#-----------------------------------------------------------------------------
sub rel_to_local ( $base, $rel ) {
    # Phase 1: Reject absolute, drive-prefixed, empty, trailing-slash, or control/Bidi inputs.
    die "ERROR: Unsafe relative path from remote API: '" . sanitize_print( $rel // '' ) . "'\n"
      if !defined($rel)
      || ref($rel)
      || !length($rel)
      || $rel =~ /[\x00-\x1f\x7f]/
      || has_bidi_or_c1($rel)
      || $rel =~ /\A[A-Za-z]:/
      || $rel =~ m{\A[\\/]}
      || $rel =~ m{[\\/]\z};

    # Phase 2: Validate every path segment and reject dot traversal or Win32 hazards.
    my @segs = split m{[\\/]}, $rel, -1;    # -1 preserves trailing empty segments
    for my $s (@segs) {
        die "ERROR: Path traversal segment in remote path: '" . sanitize_print($rel) . "'\n"
          if !length($s) || $s eq '.' || $s eq '..' || is_unsafe_win_segment($s);
    }

    # Phase 3: Walk path components incrementally, refusing any symlink along the path.
    my $cur = $base;
    for my $s (@segs) {
        $cur = File::Spec->catfile( $cur, $s );
        die "ERROR: Refusing symlink component '$cur'\n" if -l $cur;
    }

    # Phase 4: Verify canonical realpath of the deepest existing ancestor stays under $base.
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
                    # Normalize Win32 \\?\ and \\?\UNC\ extended-length prefixes before comparison.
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

#-----------------------------------------------------------------------------
# Purpose : Atomically replace $dst with $src (refusing symlink targets), using
#           MoveFileEx and backup-swap fallbacks on Windows.
# Args    : $src - Source temporary file path.
#           $dst - Destination file path (must not be a symlink).
# Returns : 1 on success; 0 on failure or symlink destination.
# Throws  : None (Win32API::File probe is trapped in eval).
#-----------------------------------------------------------------------------
sub atomic_replace ( $src, $dst ) {
    return 0 if !defined($src) || !defined($dst) || -l $dst;
    return 1 if rename( $src, $dst );

    if ( $IS_WIN && -e $dst ) {
        my $win_ok = eval {
            require Win32API::File;
            Win32API::File::MoveFileEx( $src, $dst, Win32API::File::MOVEFILE_REPLACE_EXISTING() );
        };
        return 1 if $win_ok;

        # DEFENSIVE: Backup-and-swap fallback when MoveFileEx is unavailable;
        # restores $bak if moving $src into place fails.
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

#-----------------------------------------------------------------------------
# Purpose : Atomically write raw bytes to $path via a sibling temp file,
#           applying optional mode via fchmod before close and rename.
# Args    : $path    - Destination path (must not be a symlink).
#           $content - Raw byte string to write.
#           %opts    - Optional mode => octal permission integer.
# Returns : $path on success.
# Throws  : Dies on symlink destination, temp creation failure, or write/close/
#           replace error (unlinking the temp file on failure).
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Create a caller-managed private temporary directory (mode 0700 on
#           POSIX) for sensitive staging files such as curl -K auth configs.
# Args    : $prefix - File::Temp template prefix (default 'stm-cfg-XXXXXXXX').
# Returns : Path string of the created temporary directory.
# Throws  : Dies if File::Temp::tempdir fails.
#-----------------------------------------------------------------------------
sub create_private_tempdir ( $prefix = 'stm-cfg-XXXXXXXX' ) {
    my $dir = tempdir( $prefix, TMPDIR => 1, CLEANUP => 0 );
    chmod oct('0700'), $dir unless $IS_WIN;
    return $dir;
}

#-----------------------------------------------------------------------------
# Purpose : Create a mode-0600 temporary `curl -K` config file scoping an
#           HF_TOKEN Bearer header strictly to https://huggingface.co URLs.
# Args    : $url  - Target URL (header emitted only if is_hf_url($url)).
#           %opts - Optional named arguments:
#                   token => override token (defaults to $ENV{HF_TOKEN})
#                   dir   => existing non-symlink directory for the config file
# Returns : List ($cfg_path, '-K', $cfg_path) when active, or (undef) otherwise.
# Throws  : Dies if the token contains ASCII control bytes or write/close fails.
#-----------------------------------------------------------------------------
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
    my @loc
      = ( defined $cfg_dir && !-l $cfg_dir && -d $cfg_dir )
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

#-----------------------------------------------------------------------------
# Purpose : Validate a network bind host string (defaulting empty to 127.0.0.1).
# Args    : $host - Hostname or IP address string.
# Returns : Validated host string.
# Throws  : Dies on ref, whitespace, control/Bidi chars, or leading '-'.
#-----------------------------------------------------------------------------
sub validate_host ($host) {
    $host = ( defined $host && length $host ) ? $host : '127.0.0.1';
    die "ERROR: Invalid HOST '" . sanitize_print($host) . "'\n"
      if ref($host) || $host =~ /[\s\x00-\x1f\x7f]/ || has_bidi_or_c1($host) || $host =~ /\A-/;
    return $host;
}

#-----------------------------------------------------------------------------
# Purpose : Validate a TCP port number in 1..65535 using strictly ASCII digits
#           (defaulting empty/undef to 8080).
# Args    : $port - Port scalar.
# Returns : Integer port number via int($port).
# Throws  : Dies on ref, non-ASCII/non-digit input, or out-of-range value.
#-----------------------------------------------------------------------------
sub validate_port ($port) {
    $port = ( defined $port && length $port ) ? $port : 8080;
    # Security invariant (SEC-16): Match strictly ASCII digits [0-9] so non-ASCII
    # Unicode digits (e.g. U+0660) cannot bypass port bounds validation.
    die "ERROR: Invalid PORT '" . sanitize_print($port) . "' (expected 1-65535)\n"
      unless !ref($port) && $port =~ /\A[0-9]+\z/ && $port >= 1 && $port <= 65535;
    return int($port);
}

#-----------------------------------------------------------------------------
# Purpose : Quote a scalar as a single-quoted Perl string literal (escaping
#           backslashes and single quotes) for generated launcher scripts.
# Args    : $s - Input string (defaults to '').
# Returns : Single-quoted Perl literal string.
# Throws  : None.
#-----------------------------------------------------------------------------
sub perl_sq ( $s = '' ) {
    $s //= '';
    $s =~ s/([\\'])/\\$1/g;
    return "'$s'";
}

#-----------------------------------------------------------------------------
# Purpose : Encode a scalar as a double-quoted YAML string, escaping special
#           characters and stripping ASCII control bytes.
# Args    : $v - Input string (defaults to '').
# Returns : Double-quoted YAML string scalar.
# Throws  : None.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Percent-encode each segment of a slash-delimited URI path while
#           preserving '/' separators (RFC 3986 unreserved chars left literal).
# Args    : $path - Path string (defaults to '').
# Returns : Percent-encoded URI path string.
# Throws  : None.
#-----------------------------------------------------------------------------
sub uri_escape_path ( $path = '' ) {
    $path //= '';
    return join '/', map {
        my $seg = $_;
        $seg =~ s/([^A-Za-z0-9\-_.~])/sprintf('%%%02X', ord($1))/ge;
        $seg;
    } split m{/}, $path, -1;
}

#-----------------------------------------------------------------------------
# Purpose : Percent-encode a string for URL query/parameter use, leaving RFC
#           3986 unreserved characters and ':' unencoded.
# Args    : $str - Input string (defaults to '').
# Returns : Percent-encoded string.
# Throws  : None.
#-----------------------------------------------------------------------------
sub url_encode ( $str = '' ) {
    $str //= '';
    $str =~ s/([^A-Za-z0-9\-_.~:])/sprintf('%%%02X', ord($1))/ge;
    return $str;
}

#-----------------------------------------------------------------------------
# Purpose : Derive a safe lowercase model identifier from an org/name repo slug.
# Args    : $repo - Repository slug (defaults to '').
# Returns : Sanitized identifier string (falls back to 'model' if empty/dots).
# Throws  : None.
#-----------------------------------------------------------------------------
sub make_id ( $repo = '' ) {
    my $id = lc( $repo // '' );
    $id =~ s{\A[^/]+/}{};
    $id =~ s{[^a-z0-9._-]+}{-}g;
    $id =~ s{\A[.-]+|-+\z}{}g;
    $id = 'model' if !length($id) || $id eq '.' || $id eq '..';
    return $id;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Security - Security primitives, path containment, atomic I/O, and credential scoping

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Security> distributed as
part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Security qw(
        assert_https_url
        safe_filename
        rel_to_local
        sysopen_nosymlink_ro
        atomic_write_raw
        parse_model_flags
        make_hf_curl_cfg
        sanitize_print
    );

    assert_https_url($url, 'download URL');
    my $leaf = safe_filename($name);
    my $dest = rel_to_local($models_dir, "org/model/$leaf");

    my $fh = sysopen_nosymlink_ro($dest);
    atomic_write_raw("$dest.meta", $json, mode => oct('0600'));

    my @flags = parse_model_flags(
        $raw_flags,
        forbid_bind_flags => 1,
        vars              => { host => '127.0.0.1', port => 8080 },
    );

    my ( $cfg_path, @curl_auth ) = make_hf_curl_cfg($url);

=head1 DESCRIPTION

C<AI::SaveTheModels::Security> provides the shared defense-in-depth primitives
used across L<AI::SaveTheModels>. All functions are exported on demand via
C<@EXPORT_OK>.

Key security properties include:

=over 4

=item *

B<Cross-platform path and filename safety (SEC-07)> —
C<is_unsafe_win_segment> rejects NTFS Alternate Data Stream colons, trailing
dots or spaces, Win32 wildcards/illegal characters, and reserved DOS device
names (including superscript C<COM1-3>/C<LPT1-3> variants) on all platforms.

=item *

B<Atomic symlink-free I/O (SEC-11)> — C<sysopen_nosymlink_ro> and
C<sysopen_nosymlink_wo> open descriptors with C<O_NOFOLLOW> (checking both
C<ELOOP> and BSD C<EMLINK>) and verify C<-f $fh>. C<atomic_write_raw> and
C<make_hf_curl_cfg> apply modes via C<fchmod> on the open handle.

=item *

B<Safe flag tokenization (SEC-13)> — C<parse_model_flags> parses via
C<Text::ParseWords::shellwords>, fails closed on unbalanced quotes, optionally
forbids C<--host>/C<--port>, and substitutes C<{host}>/C<{port}> only after
tokenization.

=item *

B<UTF-8-aware terminal sanitization (SEC-15)> — C<has_bidi_or_c1> and
C<sanitize_print> handle decoded UTF-8, valid raw UTF-8 byte sequences, and
single-byte Latin-1/invalid byte streams without corrupting valid UTF-8
continuation bytes.

=item *

B<ASCII-only numeric validation & control-byte rejection (SEC-16, SEC-17)> —
C<validate_port> enforces C<\A[0-9]+\z> and C<make_hf_curl_cfg> refuses any
ASCII control byte inside C<HF_TOKEN>.

=back

=head1 SUBROUTINES/METHODS

=head2 Terminal, Regex, and Encoding Sanitization

=over 4

=item C<has_bidi_or_c1( $s = '' )>

Returns C<1> if C<$s> contains Unicode C1 controls (C<U+0080>–C<U+009F>) or
Bidi override/isolate codepoints (C<U+200E>, C<U+200F>, C<U+202A>–C<U+202E>,
C<U+2066>–C<U+2069>) across decoded UTF-8, raw UTF-8, or Latin-1 strings.

=item C<sanitize_print( $s = '' )>

Strips ASCII C0/DEL (C<0x00>–C<0x1F>, C<0x7F>), C1 controls, and Bidi
overrides/isolates while preserving valid UTF-8 multibyte sequences.

=item C<compile_regex( $label, $pat )>

Compiles C<$pat> into a C<qr//> object, capping length at 512 characters and
returning C<undef> when C<$pat> is undefined or empty.

=item C<perl_sq( $s = '' )>

Escapes backslashes and single quotes and wraps C<$s> in single quotes for
generated Perl launcher scripts.

=item C<yaml_escape( $v = '' )>

Returns a double-quoted YAML scalar string with C<\>, C<">, C<\r>, C<\n>, and
C<\t> escaped and remaining ASCII control bytes stripped.

=item C<uri_escape_path( $path = '' )>

Percent-encodes each segment of a slash-delimited URI path while keeping
C</> separators and RFC 3986 unreserved characters intact.

=item C<url_encode( $str = '' )>

Percent-encodes bytes outside C<[A-Za-z0-9\-_.~:]>.

=back

=head2 URLs, Identifiers, Paths, and Command Arguments

=over 4

=item C<is_https_url( $url )>

Returns C<1> if C<$url> starts with C<https://> (case-insensitive) and
contains no whitespace or ASCII control characters.

=item C<assert_https_url( $url, $label = 'URL' )>

Returns C<$url> if C<is_https_url($url)> is true; otherwise dies.

=item C<is_hf_url( $url )>

Returns C<1> if C<$url> targets the C<https://huggingface.co> origin.

=item C<is_unsafe_win_segment( $seg )>

Returns C<1> if C<$seg> is empty, a reference, contains C<:>, ends with C<.>
or space, contains C<E<lt>E<gt>|"?*>, or matches a Windows reserved DOS device
name (SEC-07).

=item C<safe_repo( $repo )>

Returns C<1> if C<$repo> is a valid ASCII two-segment C<org/name> slug free
of dot traversal and Windows-unsafe segments.

=item C<safe_name( $val, $label = 'identifier' )>

Validates and returns an ASCII identifier matching
C<\A[A-Za-z0-9][A-Za-z0-9._-]*\z> (with C</a>), rejecting C<.>, C<..>, and
Windows-unsafe segments.

=item C<safe_filename( $val, $label = 'filename' )>

Validates and returns a leaf filename (interior spaces allowed) free of path
separators, drive prefixes, control/Bidi characters, dot traversal, and
Windows-unsafe segments.

=item C<rel_to_local( $base, $rel )>

Joins untrusted relative path C<$rel> beneath C<$base> after rejecting
absolute paths, drive prefixes, traversal/empty segments, control/Bidi chars,
Windows-unsafe segments, symlink components, and canonical C<realpath>
escapes.

=item C<assert_safe_arg( $val, $label = 'argument' )>

Validates and returns a non-empty scalar argument free of C<NUL>/C<CR>/C<LF>
and not starting with C<->.

=item C<assert_safe_cmd_args( @args )>

Validates that every element in C<@args> is a defined non-reference scalar
free of C<NUL>/C<CR>/C<LF>.

=item C<parse_model_flags( $raw, %opts )>

Splits C<$raw> via C<shellwords()>, dies on unbalanced quotes, optionally
rejects C<--host>/C<--port> when C<< forbid_bind_flags => 1 >>, and expands
C<{host}>/C<{port}> from C<< vars => \%hash >> after splitting (SEC-13).

=item C<validate_host( $host )>

Defaults empty/undef to C<'127.0.0.1'> and rejects references, whitespace,
control/Bidi characters, and leading C<->.

=item C<validate_port( $port )>

Defaults empty/undef to C<8080>, enforces ASCII C<\A[0-9]+\z> in C<1..65535>,
and returns C<int($port)> (SEC-16).

=item C<make_id( $repo = '' )>

Derives a sanitized lowercase identifier from an C<org/name> slug, defaulting
to C<'model'> when empty or dot-only.

=back

=head2 Symlink-Free File I/O, Atomic Writes, and Credentials

=over 4

=item C<assert_not_symlink( $path )>

Dies if C<$path> is defined and C<-l $path>; returns C<$path>.

=item C<sysopen_nosymlink_ro( $path )>

Opens C<$path> read-only in C<:raw> mode using C<O_RDONLY | O_NOFOLLOW>,
refusing symlinks (C<ELOOP>/C<EMLINK>) and non-regular files (SEC-11).

=item C<sysopen_nosymlink_wo( $path, %opts )>

Opens or creates C<$path> write-only in C<:raw> mode using
C<O_WRONLY | O_CREAT | O_NOFOLLOW> plus C<O_EXCL> (C<< excl => 1 >>),
C<O_APPEND> (C<< append => 1 >>), or C<O_TRUNC> (default). Applies
C<< mode => $octal >> via C<fchmod> on POSIX and refuses non-regular files
(SEC-11).

=item C<file_size_nosymlink( $path )>

Returns the byte size of regular non-symlink C<$path>, or C<undef>.

=item C<atomic_replace( $src, $dst )>

Atomically replaces C<$dst> with C<$src>, refusing symlink targets. On
Windows, falls back to C<Win32API::File::MoveFileEx>
(C<MOVEFILE_REPLACE_EXISTING>) and then a timestamped backup-rename swap.

=item C<atomic_write_raw( $path, $content, %opts )>

Writes raw bytes C<$content> to a sibling temp file, applies optional
C<< mode => $octal >> via C<fchmod> before closing, and atomically replaces
C<$path> via C<atomic_replace>.

=item C<create_private_tempdir( $prefix = 'stm-cfg-XXXXXXXX' )>

Creates a caller-cleaned temporary directory with C<chmod 0700> on POSIX.

=item C<make_hf_curl_cfg( $url, %opts )>

When C<is_hf_url($url)> is true and a non-empty token is provided via
C<< token => $tok >> or C<$ENV{HF_TOKEN}>, rejects control bytes (SEC-17),
writes a mode-0600 (C<fchmod>-before-write; SEC-11) temporary C<curl -K>
config file inside C<< dir => $cfg_dir >> (or system temp dir), and returns
C<($path, '-K', $path)>. Otherwise returns C<(undef)>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing non-HTTPS E<lt>labelE<gt>: '...'>

Thrown by C<assert_https_url> for non-C<https://> URLs or URLs containing
whitespace/control bytes.

=item C<ERROR: Unsafe E<lt>labelE<gt>: '...'> / C<ERROR: Path traversal segment in remote path: '...'>

Thrown by C<safe_name>, C<safe_filename>, C<assert_safe_arg>, and
C<rel_to_local> when input fails identifier, leaf-filename, Win32-segment, or
traversal checks.

=item C<ERROR: Resolved path escapes 'E<lt>baseE<gt>'>

Thrown by C<rel_to_local> when canonical C<realpath> resolution leaves
C<$base>.

=item C<ERROR: Refusing symlink 'E<lt>pathE<gt>'> / C<ERROR: Refusing non-regular file 'E<lt>pathE<gt>'>

Thrown by C<assert_not_symlink>, C<sysopen_nosymlink_ro>, and
C<sysopen_nosymlink_wo> on symlinks, FIFOs, devices, or directories.

=item C<ERROR: Unbalanced quotes in model flags: '...'>

Thrown by C<parse_model_flags> when C<shellwords()> cannot tokenize a non-blank
flag string (SEC-13).

=item C<ERROR: Refusing network bind flag 'E<lt>tokE<gt>' in model flags; use --host/--port or HOST/PORT instead.>

Thrown by C<parse_model_flags> when C<< forbid_bind_flags => 1 >> encounters
C<--host> or C<--port> (SEC-13).

=item C<ERROR: HF_TOKEN contains invalid control characters.>

Thrown by C<make_hf_curl_cfg> when the token contains any byte in
C<0x00>–C<0x1F> or C<0x7F> (SEC-17).

=item C<ERROR: Invalid PORT 'E<lt>portE<gt>' (expected 1-65535)>

Thrown by C<validate_port> for non-ASCII, non-numeric, or out-of-range ports
(SEC-16).

=item C<ERROR: E<lt>labelE<gt> regex exceeds 512 characters.>

Thrown by C<compile_regex> when a pattern exceeds 512 characters.

=item C<ERROR: Cannot finalize 'E<lt>pathE<gt>': E<lt>errnoE<gt>>

Thrown by C<atomic_write_raw> if write, close, or atomic replacement fails.

=back

=head1 CONFIGURATION AND ENVIRONMENT

=over 4

=item C<HF_TOKEN>

Read by C<make_hf_curl_cfg()> when no explicit C<token> option is passed.
Bearer headers are emitted solely for C<https://huggingface.co> URLs.

=back

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Cwd>, L<Errno>, L<Exporter>, L<Fcntl>, L<File::Basename>,
L<File::Path>, L<File::Spec>, L<File::Temp>, L<Text::ParseWords>,
L<Time::HiRes>.

=item *

Optional Windows module (runtime C<eval>): L<Win32API::File>.

=back

=head1 INCOMPATIBILITIES

=over 4

=item *

On platforms lacking C<Fcntl::O_NOFOLLOW> (such as native Windows),
C<$O_NOFOLLOW> evaluates to C<0> and symlink refusal falls back to the
preceding C<-l> check.

=item *

Windows extended-length paths (C<\\?\> and C<\\?\UNC\>) are normalized inside
C<rel_to_local>; callers on non-Windows platforms treat C<\> strictly as a
separator when splitting remote paths.

=back

=head1 BUGS AND LIMITATIONS

=over 4

=item *

Callers of C<make_hf_curl_cfg()> and C<create_private_tempdir()> are
responsible for unlinking temporary config files and removing private temp
directories after subprocess execution completes.

=item *

C<compile_regex()> caps pattern length at 512 characters as a basic guard, but
does not guarantee immunity from pathological backtracking in caller-supplied
regular expressions.

=back

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENCE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos.

Licensed under the Apache License, Version 2.0 (the "License"); you may not
use this file except in compliance with the License. You may obtain a copy of
the License at L<https://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations under
the License.

=cut

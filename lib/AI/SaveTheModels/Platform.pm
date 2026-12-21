package AI::SaveTheModels::Platform;
# ABSTRACT: Cross-platform OS/GPU detection, locking, terminal info, and tool resolution

use v5.36;

# VERSION

use Exporter       qw(import);
use Config         qw(%Config);
use Cwd            qw(realpath);
use Errno          qw(EWOULDBLOCK EAGAIN);
use Fcntl          qw(:flock O_CREAT O_RDWR);
use File::Basename qw(basename dirname);
use File::Path     qw(make_path);
use File::Spec;
use IPC::Run3 qw(run3);

use AI::SaveTheModels::Security qw(assert_not_symlink assert_safe_cmd_args rel_to_local);

our @EXPORT_OK = qw(
  is_win
  is_macos
  is_bsd
  is_linux
  exe_suffix
  can_fork
  home_dir
  default_base_dir
  default_models_dir
  is_exe
  find_tool
  resolve_tool_with_source
  detect_jobs
  detect_os_info
  detect_gpu_sdks
  install_hints
  ansi_ok
  term_cols
  acquire_lock
  release_lock
  with_locks
);

my %HELD_LOCKS;

my %DEFAULT_ALIEN_PROVIDERS = (
    curl  => ['Alien::curl'],
    cmake => [ 'Alien::cmake3', 'Alien::cmake' ],
    gmake => ['Alien::gmake'],
    make  => ['Alien::gmake'],
);

=for portability
Cross-platform tool resolution enforces the strict precedence
`explicit -> PATH -> Alien::* -> undef`. On Windows, `File::Spec->path()`
unconditionally prepends the current working directory (`.`), so
`resolve_tool_with_source` filters out `.` and relative entries to prevent CWD
binary hijacking, and `_is_win_batch_shim` strips Win32 trailing spaces/dots
before rejecting `.bat`/`.cmd` shims. Non-Windows executable checks rely on
`-x _` after `-f $p` to reuse the cached stat buffer without extra syscalls.
Canonical lock keys normalize directory paths via `Cwd::realpath` and, on
Windows, convert backslashes to `/` and case-fold with `lc` so aliases to the
same directory map to a single advisory lock entry.

=cut

=for concurrency
Advisory file locking uses non-blocking `flock(LOCK_EX | LOCK_NB)` keyed by
canonical path in the process-local `%HELD_LOCKS` table so `with_locks` can
safely re-enter locks within the same PID (`$held->{pid} == $$`) while
acquiring multiple locks in sorted canonical key order to prevent AB-BA
deadlocks. Stale table entries inherited across `fork()` are discarded
without calling `flock(LOCK_UN)` on the parent's open descriptor. Lockfiles
are never unlinked on release so concurrent processes never acquire locks on
different inodes at the same path. Descriptors are opened with `O_NOFOLLOW`
(when supported), hardened via `fchmod 0600`, marked `FD_CLOEXEC` on POSIX, and
read with a bounded 64-byte `sysread` to report the holding PID safely.

=cut

# Trivial OS family, executable suffix, and fork-capability predicates.
sub is_win ()   { return $^O eq 'MSWin32'                                   ? 1 : 0; }
sub is_macos () { return $^O eq 'darwin'                                    ? 1 : 0; }
sub is_linux () { return $^O eq 'linux'                                     ? 1 : 0; }
sub is_bsd ()   { return $^O =~ /\A(?:freebsd|openbsd|netbsd|dragonfly)\z/i ? 1 : 0; }

sub exe_suffix () { return $Config{_exe} // ''; }
sub can_fork ()   { return ( !is_win() && $Config{d_fork} ) ? 1 : 0; }

# Return the user's home directory from HOME, USERPROFILE, HOMEDRIVE/HOMEPATH, or '.'.
sub home_dir () {
    return
         $ENV{HOME}
      || $ENV{USERPROFILE}
      || (
        $ENV{HOMEDRIVE} && $ENV{HOMEPATH}
        ? "$ENV{HOMEDRIVE}$ENV{HOMEPATH}"
        : '.'
      );
}

# Return the default workspace root (<home>/local-ai).
sub default_base_dir () {
    return File::Spec->catdir( home_dir(), 'local-ai' );
}

# Return the default model storage directory (<base_dir>/models).
sub default_models_dir ( $base_dir = default_base_dir() ) {
    return File::Spec->catdir( $base_dir, 'models' );
}

# Return 1 if $p is a regular file and executable (skipping mode bit check on Win32).
sub is_exe ($p) {
    return
      defined($p) && !ref($p) && -f $p && ( is_win() || -x _ ) ? 1 : 0;  # `_` reuses -f stat buffer
}

#-----------------------------------------------------------------------------
# Purpose : Detect Windows batch command shims (.bat/.cmd) even when obfuscated
#           with trailing spaces or dots.
# Args    : $p - Candidate filesystem path (scalar or undef).
# Returns : 1 if running on MSWin32 and the trimmed path ends in .bat/.cmd;
#           0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _is_win_batch_shim ($p) {
    return 0 unless is_win() && defined $p;
    # Security invariant (SEC-02): Strip Win32 trailing spaces/dots before extension
    # matching so "shim.cmd." or "shim.bat " cannot bypass batch-shim rejection.
    ( my $trimmed = $p ) =~ s/[\s.]+\z//;
    return $trimmed =~ /\.(?:bat|cmd)\z/i ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Probe a single directory for an executable matching $name (trying
#           '' / '.EXE' / '.COM' on Windows) while refusing batch shims.
# Args    : $dir  - Directory path to search.
#           $name - Bare command name or relative exe path inside $dir.
# Returns : Matching executable path string, or undef if none found.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _probe_candidate_in_dir ( $dir, $name ) {
    my @exts = is_win() ? ( '', '.EXE', '.COM' ) : ('');
    my $base = File::Spec->catfile( $dir, $name );
    for my $ext (@exts) {
        my $p = "$base$ext";
        next      if _is_win_batch_shim($p);
        return $p if is_exe($p);
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Safely load an installed Alien::* provider module and probe its
#           bin_dir() entries for $name or the module's declared exe().
# Args    : $mod  - Fully-qualified Alien::* package name.
#           $name - Bare tool name to locate inside the Alien bin directories.
# Returns : Resolved executable path string, or undef if unavailable/invalid.
# Throws  : None (module load and Alien method errors are trapped via eval).
#-----------------------------------------------------------------------------
sub _probe_alien_module ( $mod, $name ) {
    # Phase 1: Validate strict Alien::* package name and load via require path.
    # Security invariant (SEC-04): Enforce strict ASCII Alien::* namespace syntax
    # and load via block eval + require path instead of string eval.
    return
         unless defined $mod
      && !ref($mod)
      && $mod =~ /\AAlien::[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*\z/a;
    ( my $mod_file = "$mod.pm" ) =~ s{::}{/}g;
    local $@;
    my $loaded = eval { require $mod_file; 1 };
    return unless $loaded;
    return unless $mod->can('bin_dir');

    # Phase 2: Query bin_dir() and check $name and contained $mod->exe() names.
    my @dirs = eval { $mod->bin_dir };
    return if $@ || !@dirs;

    for my $d ( grep { defined && length && -d $_ } @dirs ) {
        if ( my $p = _probe_candidate_in_dir( $d, $name ) ) {
            return $p;
        }
        if ( $mod->can('exe') ) {
            my $alien_exe = eval { $mod->exe };
            if ( !$@ && defined $alien_exe && length $alien_exe ) {
                my $safe = eval { rel_to_local( $d, $alien_exe ) };    # Ensure exe stays inside $d
                if ( !$@ && defined $safe ) {
                    my $p = _probe_candidate_in_dir( $d, $alien_exe );
                    return $p if defined $p;
                }
            }
        }
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Resolve an external executable and report its discovery source
#           following precedence: explicit -> CWD-free PATH -> Alien::*.
# Args    : $name - Tool name or explicit path-qualified executable.
#           %opts - Optional named arguments:
#                   explicit      => explicit override path from YAML/CLI
#                   path_dirs     => ArrayRef overriding File::Spec->path()
#                   alien_modules => ArrayRef overriding default Alien list
# Returns : HashRef { path => Str|undef, source => 'explicit'|'path'|'alien'|
#           undef, alien_module => Str|undef }.
# Throws  : None.
#-----------------------------------------------------------------------------
sub resolve_tool_with_source ( $name, %opts ) {
    return { path => undef, source => undef, alien_module => undef }
      unless defined $name && !ref($name) && length $name;

    my @exts = is_win() ? ( '', '.EXE', '.COM' ) : ('');

    # Phase 1: Check explicit override path or path-qualified tool name.
    my $explicit = $opts{explicit};
    if ( defined $explicit && length $explicit ) {
        for my $ext (@exts) {
            my $p = "$explicit$ext";
            next if _is_win_batch_shim($p);
            return { path => $p, source => 'explicit', alien_module => undef }
              if is_exe($p);
        }
        return { path => undef, source => undef, alien_module => undef };
    }

    if ( File::Spec->file_name_is_absolute($name) || $name =~ m{[\\/]} ) {
        for my $ext (@exts) {
            my $p = "$name$ext";
            next if _is_win_batch_shim($p);
            return { path => $p, source => 'explicit', alien_module => undef }
              if is_exe($p);
        }
        return { path => undef, source => undef, alien_module => undef };
    }

    # Phase 2: Search system PATH (rejecting .bat/.cmd shims and CWD/relative entries).
    # Security invariant (SEC-02): Filter out '.' and relative directories from
    # File::Spec->path() (Windows unconditionally prepends '.') to prevent CWD hijacking.
    my @path_dirs
      = exists $opts{path_dirs}
      ? ( grep { defined($_) && length($_) && $_ ne '.' } @{ $opts{path_dirs} } )
      : ( grep { defined($_) && length($_) && $_ ne '.' && File::Spec->file_name_is_absolute($_) }
          File::Spec->path() );

    for my $dir (@path_dirs) {
        if ( my $p = _probe_candidate_in_dir( $dir, $name ) ) {
            return { path => $p, source => 'path', alien_module => undef };
        }
    }

    # Phase 3: Fall back to installed Alien::* provider modules.
    my @aliens
      = exists $opts{alien_modules}
      ? @{ $opts{alien_modules} }
      : @{ $DEFAULT_ALIEN_PROVIDERS{ lc($name) } // [] };

    for my $mod (@aliens) {
        if ( my $p = _probe_alien_module( $mod, $name ) ) {
            return { path => $p, source => 'alien', alien_module => $mod };
        }
    }

    return { path => undef, source => undef, alien_module => undef };
}

#-----------------------------------------------------------------------------
# Purpose : Convenience wrapper returning only the resolved executable path.
# Args    : $name - Tool name or explicit path.
#           %opts - Forwarded to resolve_tool_with_source.
# Returns : Executable path string, or undef if not found.
# Throws  : None.
#-----------------------------------------------------------------------------
sub find_tool ( $name, %opts ) {
    my $res = resolve_tool_with_source( $name, %opts );
    return $res->{path};
}

#-----------------------------------------------------------------------------
# Purpose : Execute a resolved external probe command quietly without a shell
#           and return its captured stdout on exit status 0.
# Args    : @cmd - Command name followed by argument strings.
# Returns : Captured stdout string on success, or undef on error/non-zero exit.
# Throws  : Dies if any argument fails assert_safe_cmd_args (NUL/CR/LF/ref).
#-----------------------------------------------------------------------------
sub _capture_quiet (@cmd) {
    return unless @cmd;
    my $exe  = find_tool( $cmd[0] ) or return;
    my @argv = ( $exe, @cmd[ 1 .. $#cmd ] );
    assert_safe_cmd_args(@argv);
    my ( $out, $err ) = ( '', '' );
    local $@;
    my $ok = eval { run3( \@argv, \undef, \$out, \$err ); 1 };
    return ( $ok && $? == 0 ) ? $out : undef;
}

#-----------------------------------------------------------------------------
# Purpose : Detect logical CPU core count for default parallel build jobs.
# Args    : None.
# Returns : Positive integer core count (defaults to 4 when detection fails).
# Throws  : None.
#-----------------------------------------------------------------------------
sub detect_jobs () {
    return $1 + 0    # Force numeric scalar from regex capture
      if ( $ENV{NUMBER_OF_PROCESSORS} // '' ) =~ /\A([0-9]+)\z/ && $1 > 0;
    if ( !is_win() ) {
        for
          my $cmd ( ['nproc'], [ 'getconf', '_NPROCESSORS_ONLN' ], [ 'sysctl', '-n', 'hw.ncpu' ], )
        {
            my $out = _capture_quiet(@$cmd);
            return $1 + 0 if defined $out && $out =~ /([0-9]+)/ && $1 > 0;
        }
    }
    return 4;
}

#-----------------------------------------------------------------------------
# Purpose : Inspect the host OS and (on Linux) /etc/os-release metadata.
# Args    : None.
# Returns : HashRef with keys os, family, distro, and pretty.
# Throws  : None.
#-----------------------------------------------------------------------------
sub detect_os_info () {
    my %info = (
        os     => $^O,
        family => (
              is_win()   ? 'windows'
            : is_macos() ? 'macos'
            : is_bsd()   ? 'bsd'
            : is_linux() ? 'linux'
            :              'other'
        ),
        distro => '',
        pretty => $^O,
    );

    if ( is_linux() && -r '/etc/os-release' ) {
        if ( open my $fh, '<', '/etc/os-release' ) {
            while ( my $line = <$fh> ) {
                if ( $line =~ /\AID=["']?([^"'\r\n]+)["']?/ ) {
                    $info{distro} = lc($1);
                }
                elsif ( $line =~ /\APRETTY_NAME=["']?([^"'\r\n]+)["']?/ ) {
                    $info{pretty} = $1;
                }
            }
            close $fh;
        }
    }
    elsif ( is_macos() ) {
        $info{distro} = 'macos';
        $info{pretty} = 'macOS';
    }
    elsif ( is_bsd() ) {
        $info{distro} = lc($^O);
        $info{pretty} = $^O;
    }
    elsif ( is_win() ) {
        $info{distro} = 'windows';
        $info{pretty} = 'Windows';
    }
    return \%info;
}

#-----------------------------------------------------------------------------
# Purpose : Probe for installed GPU SDK CLI tools across CUDA, Vulkan, ROCm,
#           and macOS Metal backends.
# Args    : None.
# Returns : HashRef keyed by backend (cuda, vulkan, rocm, metal), each mapped
#           to { available => 0|1, tools => { name => path } }.
# Throws  : None.
#-----------------------------------------------------------------------------
sub detect_gpu_sdks () {
    my %sdks = (
        cuda   => { available => 0, tools => {} },
        vulkan => { available => 0, tools => {} },
        rocm   => { available => 0, tools => {} },
        metal  => { available => 0, tools => {} },
    );

    for my $t (qw(nvcc nvidia-smi)) {
        if ( my $p = find_tool($t) ) {
            $sdks{cuda}{tools}{$t} = $p;
            $sdks{cuda}{available} = 1;
        }
    }
    for my $t (qw(vulkaninfo glslc)) {
        if ( my $p = find_tool($t) ) {
            $sdks{vulkan}{tools}{$t} = $p;
            $sdks{vulkan}{available} = 1;
        }
    }
    for my $t (qw(rocminfo hipcc)) {
        if ( my $p = find_tool($t) ) {
            $sdks{rocm}{tools}{$t} = $p;
            $sdks{rocm}{available} = 1;
        }
    }
    if ( is_macos() ) {
        if ( my $p = find_tool('xcrun') ) {
            $sdks{metal}{tools}{xcrun} = $p;
            $sdks{metal}{available} = 1;
        }
    }
    return \%sdks;
}

#-----------------------------------------------------------------------------
# Purpose : Return OS/distribution-specific package manager commands for
#           weights-only and full source-build prerequisites.
# Args    : $os_info - Optional HashRef from detect_os_info() (auto-detected
#                      if omitted).
# Returns : HashRef with keys 'weights' and 'full' containing command hints.
# Throws  : None.
#-----------------------------------------------------------------------------
sub install_hints ( $os_info = detect_os_info() ) {
    my $distro = lc( $os_info->{distro} // '' );
    my $family = lc( $os_info->{family} // '' );

    if ( $distro =~ /\A(?:debian|ubuntu|pop|linuxmint|kali|raspbian)\z/ ) {
        return {
            weights => 'sudo apt-get update && sudo apt-get install -y perl curl',
            full    =>
              'sudo apt-get update && sudo apt-get install -y perl git cmake build-essential curl libcurl4-openssl-dev libvulkan-dev glslc mesa-vulkan-drivers vulkan-tools spirv-headers python3-venv espeak-ng',
        };
    }
    if ( $distro =~ /\A(?:fedora|rhel|centos|rocky|almalinux)\z/ ) {
        return {
            weights => 'sudo dnf install -y perl curl',
            full    =>
              'sudo dnf install -y perl git cmake gcc gcc-c++ make curl libcurl-devel vulkan-headers vulkan-loader-devel glslc mesa-vulkan-drivers vulkan-tools spirv-headers python3 espeak-ng',
        };
    }
    if ( $distro =~ /\A(?:arch|manjaro|endeavouros|cachyos)\z/ ) {
        return {
            weights => 'sudo pacman -S --needed perl curl',
            full    =>
              'sudo pacman -S --needed perl git cmake base-devel curl vulkan-headers vulkan-icd-loader shaderc vulkan-tools spirv-headers python espeak-ng',
        };
    }
    if ( $distro =~ /\A(?:opensuse|sles|suse)/ ) {
        return {
            weights => 'sudo zypper install -y perl curl',
            full    =>
              'sudo zypper install -y perl git cmake gcc-c++ make curl libcurl-devel vulkan-headers vulkan-devel shaderc vulkan-tools spirv-headers python3 espeak-ng',
        };
    }
    if ( $distro eq 'alpine' ) {
        return {
            weights => 'sudo apk add perl curl',
            full    =>
              'sudo apk add perl git cmake build-base curl curl-dev vulkan-headers vulkan-loader-dev shaderc python3 espeak-ng',
        };
    }
    if ( $distro eq 'freebsd' ) {
        return {
            weights => 'sudo pkg install -y perl5 curl',
            full    =>
              'sudo pkg install -y perl5 git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python3 espeak-ng',
        };
    }
    if ( $distro eq 'openbsd' ) {
        return {
            weights => 'doas pkg_add curl',
            full    =>
              'doas pkg_add git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python3 espeak-ng',
        };
    }
    if ( $distro eq 'netbsd' ) {
        return {
            weights => 'sudo pkgin install perl curl',
            full    =>
              'sudo pkgin install perl git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python311 espeak-ng',
        };
    }
    if ( $family eq 'macos' ) {
        return {
            weights => 'curl and perl are preinstalled on macOS (install CPAN deps with cpanm)',
            full    => 'xcode-select --install && brew install git cmake python espeak-ng',
        };
    }
    if ( $family eq 'windows' ) {
        return {
            weights => 'Install Strawberry Perl (curl.exe is built into Windows 10/11)',
            full    =>
              'winget install Git.Git Kitware.CMake Python.Python.3.12 Microsoft.VisualStudio.2022.BuildTools',
        };
    }
    return {
        weights =>
          'Install perl >= 5.36 and curl (or use the built-in pure-Perl HTTP::Tiny downloader)',
        full =>
          'Install git, cmake, a C/C++ compiler toolchain, python3, and GPU SDKs for your platform',
    };
}

#-----------------------------------------------------------------------------
# Purpose : Determine whether ANSI escape sequences are safe to emit on STDOUT.
# Args    : None.
# Returns : 1 if STDOUT is a TTY with ANSI support (or Win32::Console::ANSI
#           loads on Windows); 0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub ansi_ok () {
    return 0 unless -t *STDOUT;
    return 1 unless is_win();
    return 1
      if $ENV{WT_SESSION}
      || $ENV{TERM_PROGRAM}
      || $ENV{ANSICON}
      || $ENV{TERM};
    local $@;
    return eval { require Win32::Console::ANSI; 1 } ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Detect terminal column width via Term::ReadKey, $ENV{COLUMNS}, or
#           `tput cols` (on POSIX TTYs).
# Args    : None.
# Returns : Integer column count >= 20 (defaults to 80 when unavailable).
# Throws  : None.
#-----------------------------------------------------------------------------
sub term_cols () {
    local $@;
    my $rk_cols = eval {
        require Term::ReadKey;
        my ($w) = Term::ReadKey::GetTerminalSize(*STDOUT);
        $w;
    };
    return $rk_cols if defined $rk_cols && $rk_cols =~ /\A[0-9]+\z/ && $rk_cols >= 20;

    return $1 + 0
      if ( $ENV{COLUMNS} // '' ) =~ /\A([0-9]+)\z/ && $1 >= 20;

    if ( !is_win() && -t *STDOUT ) {
        my $out = _capture_quiet( 'tput', 'cols' );
        return $1 + 0 if defined $out && $out =~ /([0-9]+)/ && $1 >= 20;
    }
    return 80;
}

#-----------------------------------------------------------------------------
# Purpose : Normalize a lockfile path to a canonical key suitable for sorting
#           and PID-reentrant lookup in %HELD_LOCKS.
# Args    : $lock_path - Path to the lockfile.
# Returns : Canonical string key (realpath-resolved directory + basename;
#           slash-normalized and lowercased on Windows).
# Throws  : None.
#-----------------------------------------------------------------------------
sub _canonical_lock_key ($lock_path) {
    my $abs      = File::Spec->rel2abs($lock_path);
    my $dir      = dirname($abs);
    my $base     = basename($abs);
    my $real_dir = ( -d $dir )        ? realpath($dir) : undef;
    my $norm_dir = defined($real_dir) ? $real_dir      : File::Spec->canonpath($dir);
    my $key      = File::Spec->catfile( $norm_dir, $base );
    if ( is_win() ) {
        $key =~ s{\\}{/}g;
        $key = lc($key);
    }
    return $key;
}

#-----------------------------------------------------------------------------
# Purpose : Acquire a non-blocking exclusive advisory flock() on $lock_path
#           with optional PID-scoped reentrancy, O_NOFOLLOW, fchmod 0600, and
#           FD_CLOEXEC hardening. Lockfiles are never unlinked on release.
# Args    : $lock_path - Path to the lockfile (must not be a symlink).
#           %opts      - Optional named arguments:
#                        reentrant => Bool (default 0; share lock within PID)
# Returns : Opaque lock token HashRef to pass to release_lock().
# Throws  : Dies on symlink lockfile, open/lock failure, or contention (with
#           bounded ASCII PID extracted from the lockfile).
#-----------------------------------------------------------------------------
sub acquire_lock ( $lock_path, %opts ) {
    # Phase 1: Refuse symlink targets and handle PID-scoped reentrant hits.
    assert_not_symlink($lock_path);
    my $reentrant = $opts{reentrant} ? 1 : 0;
    my $key       = _canonical_lock_key($lock_path);

    if ( $reentrant && exists $HELD_LOCKS{$key} ) {
        my $held = $HELD_LOCKS{$key};
        if ( $held->{pid} == $$ ) {
            $held->{refcount}++;
            return { key => $key, path => $lock_path, reentrant => 1 };
        }
        # DEFENSIVE: Drop stale table entries inherited across fork() without
        # calling flock(LOCK_UN) on the parent process's shared open descriptor.
        delete $HELD_LOCKS{$key};
    }

    # Phase 2: Ensure parent directory exists and open lockfile atomically.
    my $dir = dirname($lock_path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;
    # Re-compute canonical key in case $dir was newly created above
    $key = _canonical_lock_key($lock_path);

    my $flags    = O_CREAT | O_RDWR;
    my $nofollow = eval { Fcntl::O_NOFOLLOW() };
    $flags |= $nofollow if defined $nofollow && !$@;

    sysopen( my $fh, $lock_path, $flags, oct('0600') )
      or die "ERROR: Cannot open lockfile '$lock_path': $!\n";
# Security invariant (SEC-11): Use fchmod on the open lockfile descriptor rather than pathname chmod.
    chmod oct('0600'), $fh unless is_win();

    if ( !is_win() ) {
        eval {
            my $fd_flags = fcntl( $fh, Fcntl::F_GETFD(), 0 );
            fcntl( $fh, Fcntl::F_SETFD(), $fd_flags | Fcntl::FD_CLOEXEC() )
              if defined $fd_flags;
        };
    }

    # Phase 3: Attempt non-blocking exclusive flock and report holder PID on contention.
    if ( !flock( $fh, LOCK_EX | LOCK_NB ) ) {
        my $err = $!;
        if ( $err == EWOULDBLOCK || $err == EAGAIN ) {
            # Security invariant (SEC-15): Bound lockfile PID read and accept ASCII digits only.
            sysseek( $fh, 0, 0 );
            my $buf = '';
            sysread( $fh, $buf, 64 );
            my $holder = ( $buf =~ /\A\s*([0-9]+)/a ) ? $1 : 'unknown';
            close $fh;
            die "ERROR: Another stm instance (PID $holder) is already writing to '"
              . dirname($lock_path) . "'.\n";
        }
        close $fh;
        die "ERROR: Cannot lock '$lock_path': $err\n";
    }

    # Phase 4: Record current PID inside the locked file and register if reentrant.
    seek( $fh, 0, 0 );
    truncate( $fh, 0 );
    print {$fh} "$$\n";
    $fh->flush if $fh->can('flush');

    if ($reentrant) {
        $HELD_LOCKS{$key} = {
            fh       => $fh,
            path     => $lock_path,
            pid      => $$,
            refcount => 1,
        };
        return { key => $key, fh => $fh, path => $lock_path, reentrant => 0 };
    }

    return { fh => $fh, path => $lock_path, reentrant => 0 };
}

#-----------------------------------------------------------------------------
# Purpose : Release a lock token acquired by acquire_lock(), decrementing the
#           refcount for reentrant locks and unlocking/closing only when zero.
# Args    : $lock - Lock token HashRef returned by acquire_lock().
# Returns : 1 on release/refcount decrement, or undef if token is invalid or
#           inherited from a parent PID.
# Throws  : None.
#-----------------------------------------------------------------------------
sub release_lock ($lock) {
    return unless ref($lock) eq 'HASH';
    my $key = $lock->{key};
    if ( defined $key && exists $HELD_LOCKS{$key} ) {
        my $held = $HELD_LOCKS{$key};
        if ( $held->{pid} != $$ ) {
            delete $HELD_LOCKS{$key};
            return;
        }
        $held->{refcount}--;
        return 1 if $held->{refcount} > 0;
        delete $HELD_LOCKS{$key};
        if ( my $fh = delete $held->{fh} ) {
            flock( $fh, LOCK_UN );
            close($fh);
        }
        return 1;
    }
    if ( $lock->{fh} ) {
        flock( $lock->{fh}, LOCK_UN );
        close( delete $lock->{fh} );
        return 1;
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Execute a callback while holding one or more advisory locks in
#           deduplicated, sorted canonical key order (deadlock-free), with
#           guaranteed LIFO release on normal return or exception.
# Args    : $lock_paths_ref - ArrayRef of lockfile paths (undef/empty ignored).
#           $code           - CodeRef to invoke while holding the locks.
# Returns : Preserves list/scalar/void calling context of $code->().
# Throws  : Re-throws any exception raised by lock acquisition or $code->().
#-----------------------------------------------------------------------------
sub with_locks ( $lock_paths_ref, $code ) {
    # Phase 1: Deduplicate and sort lock targets by canonical key to prevent AB-BA deadlocks.
    my %by_key;
    for my $p ( grep { defined && length } @{ $lock_paths_ref // [] } ) {
        my $k = _canonical_lock_key($p);
        $by_key{$k} //= $p;
    }
    my @ordered_paths = map { $by_key{$_} } sort keys %by_key;
    return $code->() unless @ordered_paths;

    my @acquired;
    my $want = wantarray;
    my ( @ret, $sret );

    # Phase 2: Acquire locks in order, invoke $code in caller context, and unwind LIFO.
    local $@;
    my $ok = eval {
        for my $p (@ordered_paths) {
            push @acquired, acquire_lock( $p, reentrant => 1 );
        }
        if ($want) {
            @ret = $code->();
        }
        elsif ( defined $want ) {
            $sret = $code->();
        }
        else {
            $code->();
        }
        1;
    };
    my $err = $@;

    for my $lk ( reverse @acquired ) {
        eval { release_lock($lk) };
    }

    die $err unless $ok;
    return $want ? @ret : $sret;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Platform - Cross-platform OS/GPU detection, locking, terminal info, and tool resolution

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Platform> distributed as
part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Platform qw(
        is_win
        default_models_dir
        resolve_tool_with_source
        detect_jobs
        with_locks
    );

    my $tool = resolve_tool_with_source('curl');
    if ( defined $tool->{path} ) {
        print "Using $tool->{path} (source: $tool->{source})\n";
    }

    my $jobs = detect_jobs();
    my $models_dir = default_models_dir();

    with_locks(
        [ "$models_dir/.stm.lock" ],
        sub {
            # Mutate shared state safely while holding the advisory lock
        },
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Platform> centralizes operating-system detection, CPU
core probing, GPU SDK checks, distribution-specific installation hints,
terminal capability checks, deadlock-free advisory lockfiles, and hardened
external binary resolution.

All functions are exported on demand via C<@EXPORT_OK>.

External binary discovery follows the strict precedence:

    explicit path -> CWD-free system PATH -> installed Alien::* module -> undef

On Windows, relative entries and C<.> are stripped from C<File::Spec-E<gt>path()>
to prevent current-directory hijacking, and C<.bat>/C<.cmd> batch shims are
rejected even when obfuscated with trailing dots or spaces (SEC-02).
Dynamic fallback module loading is restricted to the ASCII C<Alien::*>
namespace using block C<eval { require $mod_file; 1 }> (SEC-04).

=head1 SUBROUTINES/METHODS

=head2 OS Predicates and Default Paths

=over 4

=item C<is_win()>

Returns C<1> on C<MSWin32>, C<0> otherwise.

=item C<is_macos()>

Returns C<1> on C<darwin>, C<0> otherwise.

=item C<is_linux()>

Returns C<1> on C<linux>, C<0> otherwise.

=item C<is_bsd()>

Returns C<1> on C<freebsd>, C<openbsd>, C<netbsd>, or C<dragonfly>
(case-insensitive), C<0> otherwise.

=item C<exe_suffix()>

Returns C<$Config{_exe}> (for example C<'.exe'> on Windows, C<''> on POSIX).

=item C<can_fork()>

Returns C<1> when not running on Windows and C<$Config{d_fork}> is true.

=item C<home_dir()>

Returns the user home directory from C<HOME>, C<USERPROFILE>,
C<HOMEDRIVE>/C<HOMEPATH>, or C<'.'> as a last resort.

=item C<default_base_dir()>

Returns C<< File::Spec->catdir( home_dir(), 'local-ai' ) >>.

=item C<default_models_dir( $base_dir = default_base_dir() )>

Returns C<< File::Spec->catdir( $base_dir, 'models' ) >>.

=back

=head2 Tool Resolution

=over 4

=item C<is_exe( $path )>

Returns C<1> if C<$path> is a defined non-reference regular file and (on POSIX)
executable.

=item C<resolve_tool_with_source( $name, %opts )>

Resolves C<$name> and returns a hashref with keys C<path>, C<source>
(C<'explicit'>, C<'path'>, C<'alien'>, or C<undef>), and C<alien_module>.
Accepts optional C<explicit>, C<path_dirs> (arrayref), and C<alien_modules>
(arrayref). Built-in Alien fallback mappings cover C<curl>, C<cmake>,
C<gmake>, and C<make>.

=item C<find_tool( $name, %opts )>

Convenience wrapper returning C<< resolve_tool_with_source( $name, %opts )->{path} >>.

=back

=head2 Hardware, OS, and Terminal Probing

=over 4

=item C<detect_jobs()>

Detects logical CPU count via C<NUMBER_OF_PROCESSORS>, C<nproc>,
C<getconf _NPROCESSORS_ONLN>, or C<sysctl -n hw.ncpu>, defaulting to C<4>.

=item C<detect_os_info()>

Returns a hashref with keys C<os>, C<family> (C<'windows'>, C<'macos'>,
C<'bsd'>, C<'linux'>, or C<'other'>), C<distro>, and C<pretty>. On Linux,
parses C<ID> and C<PRETTY_NAME> from F</etc/os-release> when readable.

=item C<detect_gpu_sdks()>

Probes for CUDA (C<nvcc>, C<nvidia-smi>), Vulkan (C<vulkaninfo>, C<glslc>),
ROCm (C<rocminfo>, C<hipcc>), and macOS Metal (C<xcrun>) tools. Returns a
hashref keyed by backend with C<< { available => 0|1, tools => \%paths } >>.

=item C<install_hints( $os_info = detect_os_info() )>

Returns a hashref with C<weights> and C<full> prerequisite installation
command hints tailored to the detected distribution or OS family.

=item C<ansi_ok()>

Returns C<1> if C<STDOUT> is a TTY supporting ANSI escape sequences (checking
C<WT_SESSION>, C<TERM_PROGRAM>, C<ANSICON>, C<TERM>, and optionally
L<Win32::Console::ANSI> on Windows).

=item C<term_cols()>

Returns terminal width (C<E<gt>= 20>) via L<Term::ReadKey>, C<COLUMNS>, or
C<tput cols>, defaulting to C<80>.

=back

=head2 Advisory File Locking

=over 4

=item C<acquire_lock( $lock_path, %opts )>

Refuses symlink lockfiles, opens C<$lock_path> with C<O_CREAT | O_RDWR> and
C<O_NOFOLLOW> (when available), applies C<fchmod 0600> and C<FD_CLOEXEC> on
POSIX, and acquires a non-blocking exclusive C<flock()>. Writes the current
PID into the lockfile and returns an opaque lock token hashref.

When C<< reentrant => 1 >> is passed, repeated acquisitions of the same
canonical path within the same PID increment an internal refcount instead of
self-deadlocking. Stale entries inherited across C<fork()> are discarded
safely.

=item C<release_lock( $lock )>

Releases a lock token returned by C<acquire_lock()>. For reentrant locks,
unlocks and closes the underlying descriptor only when the refcount reaches
zero. Lockfiles are intentionally never unlinked.

=item C<with_locks( \@lock_paths, \&code )>

Deduplicates C<@lock_paths> by canonical key, acquires them reentrantly in
sorted key order to prevent AB-BA deadlocks, invokes C<\&code> preserving
list/scalar/void context, and releases all acquired locks in reverse (LIFO)
order even if C<\&code> dies.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing symlink 'E<lt>lock_pathE<gt>'>

Thrown by L<AI::SaveTheModels::Security/assert_not_symlink> when C<$lock_path>
is a symbolic link.

=item C<ERROR: Cannot open lockfile 'E<lt>lock_pathE<gt>': E<lt>errnoE<gt>>

Thrown when C<sysopen> fails (for example, permission denied or C<ELOOP> when
C<O_NOFOLLOW> detects a symlink swap).

=item C<ERROR: Another stm instance (PID E<lt>pidE<gt>) is already writing to 'E<lt>dirE<gt>'.>

Thrown when C<flock()> fails with C<EWOULDBLOCK> or C<EAGAIN>. Up to 64 bytes
are read from the lockfile and validated for leading ASCII digits (C<unknown>
if absent or non-numeric; SEC-15).

=item C<ERROR: Cannot lock 'E<lt>lock_pathE<gt>': E<lt>errnoE<gt>>

Thrown when C<flock()> fails with an OS error other than contention.

=item C<ERROR: Unsafe command argument (undef, ref, or NUL/CR/LF)>

Thrown by L<AI::SaveTheModels::Security/assert_safe_cmd_args> if an internal
probe command receives an invalid argument.

=back

=head1 CONFIGURATION AND ENVIRONMENT

=over 4

=item C<HOME>, C<USERPROFILE>, C<HOMEDRIVE>, C<HOMEPATH>

Consulted by C<home_dir()> to locate the default C<local-ai> base directory.

=item C<PATH>

Read indirectly via C<< File::Spec->path() >> during tool resolution; C<.> and
relative entries are excluded (SEC-02).

=item C<NUMBER_OF_PROCESSORS>

Used by C<detect_jobs()> when set to a positive ASCII integer.

=item C<WT_SESSION>, C<TERM_PROGRAM>, C<ANSICON>, C<TERM>

Consulted by C<ansi_ok()> on Windows to detect ANSI-capable terminals.

=item C<COLUMNS>

Consulted by C<term_cols()> when L<Term::ReadKey> is unavailable or returns
no width.

=back

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Config>, L<Cwd>, L<Errno>, L<Exporter>, L<Fcntl>,
L<File::Basename>, L<File::Path>, L<File::Spec>.

=item *

CPAN modules: L<IPC::Run3>.

=item *

Optional runtime-loaded modules: L<Term::ReadKey>, L<Win32::Console::ANSI>
(Windows), C<Alien::curl>, C<Alien::cmake3>, C<Alien::cmake>, C<Alien::gmake>.

=item *

Distribution modules: L<AI::SaveTheModels::Security>.

=item *

Optional external CLI tools probed when present: C<nproc>, C<getconf>,
C<sysctl>, C<tput>, C<nvcc>, C<nvidia-smi>, C<vulkaninfo>, C<glslc>,
C<rocminfo>, C<hipcc>, C<xcrun>.

=back

=head1 INCOMPATIBILITIES

=over 4

=item *

On Windows (C<MSWin32>), C<can_fork()> returns C<0>, C<fchmod> and
C<FD_CLOEXEC> are skipped, and C<O_NOFOLLOW> may evaluate to C<0> (relying on
the preceding C<-l> symlink check).

=item *

C<.bat> and C<.cmd> Windows command shims are deliberately refused during tool
resolution to avoid C<cmd.exe> metacharacter injection.

=back

=head1 BUGS AND LIMITATIONS

=over 4

=item *

C<detect_jobs()> falls back to C<4> if no OS counter is available.

=item *

When a caller passes an explicit C<path_dirs> arrayref to
C<resolve_tool_with_source()>, C<.> is filtered out but other relative test
directories are honored to support isolated unit tests; production callers
omit C<path_dirs> so all relative C<PATH> entries are dropped.

=item *

Lockfiles remain on disk after C<release_lock()> by design to avoid POSIX
unlink/recreate split-brain inode races.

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

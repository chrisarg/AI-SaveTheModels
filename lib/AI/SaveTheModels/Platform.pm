package AI::SaveTheModels::Platform;
# ABSTRACT: Cross-platform OS/GPU detection, locking, terminal info, and tool resolution

use v5.36;

# VERSION

use Exporter qw(import);
use Config qw(%Config);
use Cwd qw(realpath);
use Errno qw(EWOULDBLOCK EAGAIN);
use Fcntl qw(:flock O_CREAT O_RDWR);
use File::Basename qw(basename dirname);
use File::Path qw(make_path);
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

sub is_win ()   { return $^O eq 'MSWin32' ? 1 : 0; }
sub is_macos () { return $^O eq 'darwin'  ? 1 : 0; }
sub is_linux () { return $^O eq 'linux'   ? 1 : 0; }
sub is_bsd ()   { return $^O =~ /\A(?:freebsd|openbsd|netbsd|dragonfly)\z/i ? 1 : 0; }

sub exe_suffix () { return $Config{_exe} // ''; }
sub can_fork ()   { return ( !is_win() && $Config{d_fork} ) ? 1 : 0; }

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

sub default_base_dir () {
    return File::Spec->catdir( home_dir(), 'local-ai' );
}

sub default_models_dir ( $base_dir = default_base_dir() ) {
    return File::Spec->catdir( $base_dir, 'models' );
}

sub is_exe ($p) {
    return defined($p) && !ref($p) && -f $p && ( is_win() || -x _ ) ? 1 : 0;
}

sub _is_win_batch_shim ($p) {
    return 0 unless is_win() && defined $p;
    # Security invariant (SEC-02): Strip Win32 trailing spaces/dots before extension
    # matching so "shim.cmd." or "shim.bat " cannot bypass batch-shim rejection.
    ( my $trimmed = $p ) =~ s/[\s.]+\z//;
    return $trimmed =~ /\.(?:bat|cmd)\z/i ? 1 : 0;
}

sub _probe_candidate_in_dir ( $dir, $name ) {
    my @exts = is_win() ? ( '', '.EXE', '.COM' ) : ('');
    my $base = File::Spec->catfile( $dir, $name );
    for my $ext (@exts) {
        my $p = "$base$ext";
        next if _is_win_batch_shim($p);
        return $p if is_exe($p);
    }
    return;
}

sub _probe_alien_module ( $mod, $name ) {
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

    my @dirs = eval { $mod->bin_dir };
    return if $@ || !@dirs;

    for my $d ( grep { defined && length && -d $_ } @dirs ) {
        if ( my $p = _probe_candidate_in_dir( $d, $name ) ) {
            return $p;
        }
        if ( $mod->can('exe') ) {
            my $alien_exe = eval { $mod->exe };
            if ( !$@ && defined $alien_exe && length $alien_exe ) {
                my $safe = eval { rel_to_local( $d, $alien_exe ) };
                if ( !$@ && defined $safe ) {
                    my $p = _probe_candidate_in_dir( $d, $alien_exe );
                    return $p if defined $p;
                }
            }
        }
    }
    return;
}

sub resolve_tool_with_source ( $name, %opts ) {
    return { path => undef, source => undef, alien_module => undef }
      unless defined $name && !ref($name) && length $name;

    my @exts = is_win() ? ( '', '.EXE', '.COM' ) : ('');

    # 1. Explicit path from YAML/CLI or path-qualified name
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

    # 2. System PATH (rejecting .bat/.cmd shims on Windows and CWD/relative entries)
    # Security invariant (SEC-02): Filter out '.' and relative directories from
    # File::Spec->path() (Windows unconditionally prepends '.') to prevent CWD hijacking.
    my @path_dirs =
      exists $opts{path_dirs}
      ? ( grep { defined($_) && length($_) && $_ ne '.' } @{ $opts{path_dirs} } )
      : (
        grep {
            defined($_)
              && length($_)
              && $_ ne '.'
              && File::Spec->file_name_is_absolute($_)
        } File::Spec->path()
      );

    for my $dir (@path_dirs) {
        if ( my $p = _probe_candidate_in_dir( $dir, $name ) ) {
            return { path => $p, source => 'path', alien_module => undef };
        }
    }

    # 3. Installed Alien::* fallback providers
    my @aliens =
      exists $opts{alien_modules}
      ? @{ $opts{alien_modules} }
      : @{ $DEFAULT_ALIEN_PROVIDERS{ lc($name) } // [] };

    for my $mod (@aliens) {
        if ( my $p = _probe_alien_module( $mod, $name ) ) {
            return { path => $p, source => 'alien', alien_module => $mod };
        }
    }

    return { path => undef, source => undef, alien_module => undef };
}

sub find_tool ( $name, %opts ) {
    my $res = resolve_tool_with_source( $name, %opts );
    return $res->{path};
}

sub _capture_quiet (@cmd) {
    return unless @cmd;
    my $exe = find_tool( $cmd[0] ) or return;
    my @argv = ( $exe, @cmd[ 1 .. $#cmd ] );
    assert_safe_cmd_args(@argv);
    my ( $out, $err ) = ( '', '' );
    local $@;
    my $ok = eval { run3( \@argv, \undef, \$out, \$err ); 1 };
    return ( $ok && $? == 0 ) ? $out : undef;
}

sub detect_jobs () {
    return $1 + 0
      if ( $ENV{NUMBER_OF_PROCESSORS} // '' ) =~ /\A([0-9]+)\z/ && $1 > 0;
    if ( !is_win() ) {
        for my $cmd (
            ['nproc'],
            [ 'getconf', '_NPROCESSORS_ONLN' ],
            [ 'sysctl',  '-n', 'hw.ncpu' ],
          )
        {
            my $out = _capture_quiet(@$cmd);
            return $1 + 0 if defined $out && $out =~ /([0-9]+)/ && $1 > 0;
        }
    }
    return 4;
}

sub detect_os_info () {
    my %info = (
        os     => $^O,
        family => (
            is_win()     ? 'windows'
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

sub install_hints ( $os_info = detect_os_info() ) {
    my $distro = lc( $os_info->{distro} // '' );
    my $family = lc( $os_info->{family} // '' );

    if ( $distro =~ /\A(?:debian|ubuntu|pop|linuxmint|kali|raspbian)\z/ ) {
        return {
            weights => 'sudo apt-get update && sudo apt-get install -y perl curl',
            full    => 'sudo apt-get update && sudo apt-get install -y perl git cmake build-essential curl libcurl4-openssl-dev libvulkan-dev glslc mesa-vulkan-drivers vulkan-tools spirv-headers python3-venv espeak-ng',
        };
    }
    if ( $distro =~ /\A(?:fedora|rhel|centos|rocky|almalinux)\z/ ) {
        return {
            weights => 'sudo dnf install -y perl curl',
            full    => 'sudo dnf install -y perl git cmake gcc gcc-c++ make curl libcurl-devel vulkan-headers vulkan-loader-devel glslc mesa-vulkan-drivers vulkan-tools spirv-headers python3 espeak-ng',
        };
    }
    if ( $distro =~ /\A(?:arch|manjaro|endeavouros|cachyos)\z/ ) {
        return {
            weights => 'sudo pacman -S --needed perl curl',
            full    => 'sudo pacman -S --needed perl git cmake base-devel curl vulkan-headers vulkan-icd-loader shaderc vulkan-tools spirv-headers python espeak-ng',
        };
    }
    if ( $distro =~ /\A(?:opensuse|sles|suse)/ ) {
        return {
            weights => 'sudo zypper install -y perl curl',
            full    => 'sudo zypper install -y perl git cmake gcc-c++ make curl libcurl-devel vulkan-headers vulkan-devel shaderc vulkan-tools spirv-headers python3 espeak-ng',
        };
    }
    if ( $distro eq 'alpine' ) {
        return {
            weights => 'sudo apk add perl curl',
            full    => 'sudo apk add perl git cmake build-base curl curl-dev vulkan-headers vulkan-loader-dev shaderc python3 espeak-ng',
        };
    }
    if ( $distro eq 'freebsd' ) {
        return {
            weights => 'sudo pkg install -y perl5 curl',
            full    => 'sudo pkg install -y perl5 git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python3 espeak-ng',
        };
    }
    if ( $distro eq 'openbsd' ) {
        return {
            weights => 'doas pkg_add curl',
            full    => 'doas pkg_add git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python3 espeak-ng',
        };
    }
    if ( $distro eq 'netbsd' ) {
        return {
            weights => 'sudo pkgin install perl curl',
            full    => 'sudo pkgin install perl git cmake gmake curl vulkan-headers vulkan-loader shaderc vulkan-tools spirv-headers python311 espeak-ng',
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
            full    => 'winget install Git.Git Kitware.CMake Python.Python.3.12 Microsoft.VisualStudio.2022.BuildTools',
        };
    }
    return {
        weights => 'Install perl >= 5.36 and curl (or use the built-in pure-Perl HTTP::Tiny downloader)',
        full    => 'Install git, cmake, a C/C++ compiler toolchain, python3, and GPU SDKs for your platform',
    };
}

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

sub _canonical_lock_key ($lock_path) {
    my $abs = File::Spec->rel2abs($lock_path);
    my $dir = dirname($abs);
    my $base = basename($abs);
    my $real_dir = ( -d $dir ) ? realpath($dir) : undef;
    my $norm_dir = defined($real_dir) ? $real_dir : File::Spec->canonpath($dir);
    my $key = File::Spec->catfile( $norm_dir, $base );
    if ( is_win() ) {
        $key =~ s{\\}{/}g;
        $key = lc($key);
    }
    return $key;
}

sub acquire_lock ( $lock_path, %opts ) {
    assert_not_symlink($lock_path);
    my $reentrant = $opts{reentrant} ? 1 : 0;
    my $key       = _canonical_lock_key($lock_path);

    if ( $reentrant && exists $HELD_LOCKS{$key} ) {
        my $held = $HELD_LOCKS{$key};
        if ( $held->{pid} == $$ ) {
            $held->{refcount}++;
            return { key => $key, path => $lock_path, reentrant => 1 };
        }
        # Stale table entry inherited across fork: drop without unlocking parent's handle
        delete $HELD_LOCKS{$key};
    }

    my $dir = dirname($lock_path);
    make_path($dir) if length($dir) && $dir ne '.' && !-d $dir;
    # Re-compute canonical key in case $dir was newly created above
    $key = _canonical_lock_key($lock_path);

    my $flags = O_CREAT | O_RDWR;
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

sub with_locks ( $lock_paths_ref, $code ) {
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

=head1 NAME

AI::SaveTheModels::Platform - Cross-platform OS/GPU detection, locking, and tool resolution

=head1 DESCRIPTION

Centralizes OS detection, CPU job count probing, GPU SDK checks, OS-specific
prerequisite install hints, advisory lockfiles, and external binary resolution
following the strict precedence:
C<explicit path -E<gt> PATH -E<gt> installed Alien::* module -E<gt> undef>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

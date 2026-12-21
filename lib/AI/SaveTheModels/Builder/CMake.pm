package AI::SaveTheModels::Builder::CMake;
# ABSTRACT: Git + CMake configure/build engine builder with optional source archival

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Command qw(
  archive_git_source
  git_sync
  resolve_build_binary
  run_cmd
  validate_engine_env
);
use AI::SaveTheModels::Platform qw(detect_jobs find_tool is_bsd);
use AI::SaveTheModels::Security qw(
  assert_safe_arg
  assert_safe_cmd_args
  atomic_write_raw
  sanitize_print
);

with 'AI::SaveTheModels::Role::Builder';

# Security invariant (SEC-03): Block CMake script/toolchain/compiler/launcher variables
# that enable arbitrary command execution from untrusted configs unless --trust-config is set.
my $UNSAFE_CMAKE_VAR_RE =
  qr/\A(?:CMAKE_MAKE_PROGRAM|CMAKE_PROJECT_.*INCLUDE.*|CMAKE_.*_COMPILER.*|CMAKE_.*_LAUNCHER.*|CMAKE_TOOLCHAIN_FILE|CMAKE_COMMAND)\z/ia;

sub _validate_cmake_flags ( $flags_ref, %opts ) {
    my @flags = @{ $flags_ref // [] };
    assert_safe_cmd_args(@flags);
    return @flags if $opts{trust_config};

    my $i = 0;
    while ( $i < @flags ) {
        my $f = $flags[$i];
        if ( $f =~ /\A-D([A-Za-z_][A-Za-z0-9_]*)(?::[A-Za-z]+)?=(.*)\z/sa ) {
            my $var = $1;
            if ( $var =~ $UNSAFE_CMAKE_VAR_RE ) {
                die "ERROR: Refusing unsafe CMake variable '"
                  . sanitize_print($var)
                  . "' from config (pass --trust-config to allow).\n";
            }
            $i++;
            next;
        }
        if ( $f eq '-D' && $i + 1 < @flags ) {
            my $next = $flags[ $i + 1 ];
            if ( $next =~ /\A([A-Za-z_][A-Za-z0-9_]*)(?::[A-Za-z]+)?=(.*)\z/sa ) {
                my $var = $1;
                if ( $var =~ $UNSAFE_CMAKE_VAR_RE ) {
                    die "ERROR: Refusing unsafe CMake variable '"
                      . sanitize_print($var)
                      . "' from config (pass --trust-config to allow).\n";
                }
                $i += 2;
                next;
            }
        }
        if ( $f eq '-G' || $f eq '-A' || $f eq '-T' ) {
            die "ERROR: CMake option '$f' requires a value.\n" if $i + 1 >= @flags;
            assert_safe_arg( $flags[ $i + 1 ], "cmake $f value" );
            $i += 2;
            next;
        }
        if ( $f =~ /\A-[GAT].+/ || $f eq '-Wno-dev' || $f eq '-Wdev' ) {
            $i++;
            next;
        }
        die "ERROR: Refusing unsafe CMake flag '"
          . sanitize_print($f)
          . "' from config (pass --trust-config to allow).\n";
    }
    return @flags;
}

sub builder_name ($self) { return 'cmake'; }

sub is_built ( $self, $spec, $base_dir ) {
    my $build_dir = File::Spec->catdir( $base_dir, $spec->id, 'build' );
    return 1 if -f File::Spec->catfile( $build_dir, '.build_ok' );
    for my $t ( @{ $spec->targets } ) {
        return 1 if defined resolve_build_binary( $build_dir, $t );
    }
    return 0;
}

sub install ( $self, $spec, $base_dir, %opts ) {
    my $id        = $spec->id;
    my $src_dir   = File::Spec->catdir( $base_dir, $id );
    my $build_dir = File::Spec->catdir( $src_dir, 'build' );

    return { ok => 1, skipped => 1, id => $id, build_dir => $build_dir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    find_tool('git')   or die "ERROR: 'git' not found for building '$id'.\n";
    find_tool('cmake') or die "ERROR: 'cmake' not found for building '$id'.\n";

    my $repo = $spec->repo
      or die "ERROR: Engine '$id' (cmake) requires 'repo'.\n";

    my @cmake_flags = _validate_cmake_flags( $spec->cmake, trust_config => $opts{trust_config} );
    validate_engine_env( $spec->env, trust_config => $opts{trust_config} );

    git_sync(
        $repo, $src_dir,
        rev       => $spec->rev,
        recursive => $spec->recursive,
        retries   => $opts{retries} // 3,
        capture   => $opts{capture} // 0,
    );

    my @cfg_cmd = ( 'cmake', '-S', $src_dir, '-B', $build_dir, @cmake_flags );
    if ( is_bsd() && !grep { /-DCMAKE_MAKE_PROGRAM=/ } @cmake_flags ) {
        if ( my $gmake = find_tool('gmake') ) {
            push @cfg_cmd, "-DCMAKE_MAKE_PROGRAM=$gmake";
        }
    }

    my $cfg = run_cmd(
        \@cfg_cmd,
        env          => $spec->env,
        trust_config => $opts{trust_config},
        capture      => $opts{capture} // 0,
    );
    die "ERROR: CMake configure failed for '$id': $cfg->{stderr}\n" unless $cfg->{ok};

    my $jobs = int( $opts{jobs} // detect_jobs() );
    $jobs = 1 if $jobs < 1;

    my @build_cmd = ( 'cmake', '--build', $build_dir, '--config', 'Release', '-j', "$jobs" );
    if ( @{ $spec->targets } ) {
        for my $t ( @{ $spec->targets } ) {
            assert_safe_arg( $t, 'cmake target' );
        }
        push @build_cmd, ( '--target', @{ $spec->targets } );
    }

    my $bld = run_cmd(
        \@build_cmd,
        env          => $spec->env,
        trust_config => $opts{trust_config},
        capture      => $opts{capture} // 0,
    );
    die "ERROR: CMake build failed for '$id': $bld->{stderr}\n" unless $bld->{ok};

    atomic_write_raw( File::Spec->catfile( $build_dir, '.build_ok' ), "ok\n" );

    my $archived;
    if ( $spec->archive_source || $opts{archive_engines} ) {
        $archived = $self->archive( $spec, $base_dir, %opts );
    }

    return {
        ok        => 1,
        skipped   => 0,
        id        => $id,
        build_dir => $build_dir,
        archived  => $archived,
    };
}

sub archive ( $self, $spec, $base_dir, %opts ) {
    my $src_dir     = File::Spec->catdir( $base_dir, $spec->id );
    my $archive_dir = $opts{archive_dir} // File::Spec->catdir( $base_dir, 'archives' );
    return archive_git_source( $src_dir, $archive_dir, $spec->id, capture => $opts{capture} // 1 );
}

=head1 NAME

AI::SaveTheModels::Builder::CMake - Git and CMake inference engine builder

=head1 DESCRIPTION

Clones or updates a Git repository, configures and compiles CMake targets using
shell-free L<IPC::Run3>, supports BSD C<gmake> auto-detection and multi-config
Release generators, writes a C<.build_ok> stamp for C<--resume>, and optionally
archives the source tarball with a SHA256 manifest.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

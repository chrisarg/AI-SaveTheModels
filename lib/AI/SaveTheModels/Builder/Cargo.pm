package AI::SaveTheModels::Builder::Cargo;
# ABSTRACT: Rust cargo build --release engine builder

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Command qw(archive_git_source git_sync run_cmd validate_engine_env);
use AI::SaveTheModels::Platform qw(detect_jobs find_tool);
use AI::SaveTheModels::Security qw(assert_safe_arg assert_safe_cmd_args atomic_write_raw sanitize_print);

with 'AI::SaveTheModels::Role::Builder';

# Security invariant (SEC-03): Restrict cargo_flags from untrusted configs to safe
# build selection options (blocking --config, -Z, --out-dir, --target-dir, --manifest-path).
sub _validate_cargo_flags ( $flags_ref, %opts ) {
    my @flags = @{ $flags_ref // [] };
    assert_safe_cmd_args(@flags);
    return @flags if $opts{trust_config};

    my %bool_ok = map { $_ => 1 } qw(
      --locked --frozen --offline --no-default-features --all-features
    );
    my %val_ok = map { $_ => 1 } qw(
      --features -F --bin --package -p --target
    );

    my $i = 0;
    while ( $i < @flags ) {
        my $f = $flags[$i];
        if ( $bool_ok{$f} ) {
            $i++;
            next;
        }
        if ( $val_ok{$f} ) {
            die "ERROR: Cargo option '$f' requires a value.\n" if $i + 1 >= @flags;
            assert_safe_arg( $flags[ $i + 1 ], "cargo $f value" );
            $i += 2;
            next;
        }
        if ( $f =~ /\A(--(?:features|bin|package|target))=(.+)\z/sa ) {
            assert_safe_arg( $2, "cargo $1 value" );
            $i++;
            next;
        }
        die "ERROR: Refusing unsafe Cargo flag '"
          . sanitize_print($f)
          . "' from config (pass --trust-config to allow).\n";
    }
    return @flags;
}

sub builder_name ($self) { return 'cargo'; }

sub is_built ( $self, $spec, $base_dir ) {
    my $src_dir = File::Spec->catdir( $base_dir, $spec->id );
    return -f File::Spec->catfile( $src_dir, 'target', '.build_ok' ) ? 1 : 0;
}

sub install ( $self, $spec, $base_dir, %opts ) {
    my $id      = $spec->id;
    my $src_dir = File::Spec->catdir( $base_dir, $id );

    return { ok => 1, skipped => 1, id => $id, build_dir => $src_dir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    find_tool('git')   or die "ERROR: 'git' not found for building '$id'.\n";
    find_tool('cargo') or die "ERROR: 'cargo' not found for building '$id'.\n";

    my $repo = $spec->repo
      or die "ERROR: Engine '$id' (cargo) requires 'repo'.\n";

    my @cargo_flags = _validate_cargo_flags( $spec->cargo_flags, trust_config => $opts{trust_config} );
    validate_engine_env( $spec->env, trust_config => $opts{trust_config} );

    git_sync(
        $repo, $src_dir,
        rev       => $spec->rev,
        recursive => $spec->recursive,
        retries   => $opts{retries} // 3,
        capture   => $opts{capture} // 0,
    );

    my $jobs = int( $opts{jobs} // detect_jobs() );
    $jobs = 1 if $jobs < 1;

    my @cmd = ( 'cargo', 'build', '--release', '-j', "$jobs", @cargo_flags );
    my $res = run_cmd(
        \@cmd,
        cwd          => $src_dir,
        env          => $spec->env,
        trust_config => $opts{trust_config},
        capture      => $opts{capture} // 0,
    );
    die "ERROR: cargo build failed for '$id': $res->{stderr}\n" unless $res->{ok};

    atomic_write_raw( File::Spec->catfile( $src_dir, 'target', '.build_ok' ), "ok\n" );

    my $archived;
    if ( $spec->archive_source || $opts{archive_engines} ) {
        $archived = $self->archive( $spec, $base_dir, %opts );
    }

    return { ok => 1, skipped => 0, id => $id, build_dir => $src_dir, archived => $archived };
}

sub archive ( $self, $spec, $base_dir, %opts ) {
    my $src_dir     = File::Spec->catdir( $base_dir, $spec->id );
    my $archive_dir = $opts{archive_dir} // File::Spec->catdir( $base_dir, 'archives' );
    return archive_git_source( $src_dir, $archive_dir, $spec->id, capture => $opts{capture} // 1 );
}

=head1 NAME

AI::SaveTheModels::Builder::Cargo - Rust Cargo engine builder

=head1 DESCRIPTION

Clones or updates a Rust engine repository, compiles release binaries via
C<cargo build --release>, writes a C<.build_ok> stamp, and optionally archives
the Git source tarball.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

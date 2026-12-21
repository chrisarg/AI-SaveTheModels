package AI::SaveTheModels::Builder::PythonVenv;
# ABSTRACT: Python virtual environment provisioning builder (pip / uv)

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Command qw(run_cmd);
use AI::SaveTheModels::Platform qw(find_tool is_exe is_win);
use AI::SaveTheModels::Security qw(assert_https_url assert_safe_arg atomic_write_raw sanitize_print);

with 'AI::SaveTheModels::Role::Builder';

sub builder_name ($self) { return 'python_venv'; }

sub venv_dir ( $self, $spec, $base_dir ) {
    return File::Spec->catdir( $base_dir, $spec->venv_name || 'venv' );
}

sub venv_python ( $self, $spec, $base_dir ) {
    my $vdir = $self->venv_dir( $spec, $base_dir );
    return is_win()
      ? File::Spec->catfile( $vdir, 'Scripts', 'python.exe' )
      : File::Spec->catfile( $vdir, 'bin',     'python' );
}

sub is_built ( $self, $spec, $base_dir ) {
    my $vdir = $self->venv_dir( $spec, $base_dir );
    return ( -f File::Spec->catfile( $vdir, '.venv_ok' )
          && is_exe( $self->venv_python( $spec, $base_dir ) ) ) ? 1 : 0;
}

# Security invariant (SEC-03): Enforce standard PEP 508 distribution names/extras/version
# specifiers by default, blocking URL/VCS/local-path pip specs unless --trust-config is set.
my $PEP508_STD_RE =
  qr/\A[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9,._-]+\])?(?:(?:===|==|~=|!=|<=|>=|<|>)[A-Za-z0-9.*+!_,<>=-]+)?\z/a;

sub _validate_pkg_list ( $pkgs_ref, %opts ) {
    my @pkgs = @{ $pkgs_ref // [] };
    for my $p (@pkgs) {
        assert_safe_arg( $p, 'python package spec' );
        if ( !$opts{trust_config} && $p !~ $PEP508_STD_RE ) {
            die "ERROR: Refusing non-standard Python package spec '"
              . sanitize_print($p)
              . "' (URL, VCS, or local path specs require --trust-config).\n";
        }
    }
    return @pkgs;
}

sub _validate_pkgs (@pkgs) {
    return _validate_pkg_list( \@pkgs, trust_config => 0 );
}

sub install ( $self, $spec, $base_dir, %opts ) {
    my $vdir = $self->venv_dir( $spec, $base_dir );

    return { ok => 1, skipped => 1, id => $spec->id, venv_dir => $vdir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    my @torch = _validate_pkg_list( $spec->torch_pkgs, trust_config => $opts{trust_config} );
    my @extra = _validate_pkg_list( $spec->extra_pkgs, trust_config => $opts{trust_config} );

    my $use_uv = $spec->use_uv && find_tool('uv');
    my $vpy    = $self->venv_python( $spec, $base_dir );

    if ( !is_exe($vpy) ) {
        if ($use_uv) {
            my $res = run_cmd( [ 'uv', 'venv', $vdir ], capture => $opts{capture} // 0 );
            die "ERROR: uv venv creation failed: $res->{stderr}\n" unless $res->{ok};
        }
        else {
            my $py = find_tool('python3') || find_tool('python')
              or die "ERROR: Neither 'python3' nor 'python' found in PATH.\n";
            my $res = run_cmd( [ $py, '-m', 'venv', $vdir ], capture => $opts{capture} // 0 );
            die "ERROR: python -m venv failed: $res->{stderr}\n" unless $res->{ok};
        }
    }

    my $retries = $opts{retries} // 3;

    if (@torch) {
        my @cmd = $use_uv
          ? ( 'uv', 'pip', 'install', '--python', $vpy )
          : ( $vpy, '-m', 'pip', 'install', '--upgrade' );
        if ( defined $spec->index_url && length $spec->index_url ) {
            assert_https_url( $spec->index_url, 'PyTorch index_url' );
            push @cmd, ( '--index-url', $spec->index_url );
        }
        push @cmd, @torch;
        my $res = run_cmd( \@cmd, retries => $retries, capture => $opts{capture} // 0 );
        die "ERROR: PyTorch install failed: $res->{stderr}\n" unless $res->{ok};
    }

    if (@extra) {
        my @cmd = $use_uv
          ? ( 'uv', 'pip', 'install', '--python', $vpy, @extra )
          : ( $vpy, '-m', 'pip', 'install', '--upgrade', @extra );
        my $res = run_cmd( \@cmd, retries => $retries, capture => $opts{capture} // 0 );
        die "ERROR: Python extra_pkgs install failed: $res->{stderr}\n" unless $res->{ok};
    }

    atomic_write_raw( File::Spec->catfile( $vdir, '.venv_ok' ), "ok\n" );
    return { ok => 1, skipped => 0, id => $spec->id, venv_dir => $vdir, python => $vpy };
}

sub archive ( $self, $spec, $base_dir, %opts ) {
    return;
}

=head1 NAME

AI::SaveTheModels::Builder::PythonVenv - Python virtual environment builder (pip and uv)

=head1 DESCRIPTION

Creates isolated Python virtual environments (supporting multiple named venvs
per configuration), validates package specifications against flag injection,
and installs PyTorch and extra Python packages via C<python -m pip> or C<uv>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

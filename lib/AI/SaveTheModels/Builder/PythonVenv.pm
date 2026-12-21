package AI::SaveTheModels::Builder::PythonVenv;
# ABSTRACT: Python virtual environment provisioning builder (pip / uv)

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Command qw(run_cmd);
use AI::SaveTheModels::Platform         qw(find_tool is_exe is_win);
use AI::SaveTheModels::Security
  qw(assert_https_url assert_safe_arg atomic_write_raw sanitize_print);

with 'AI::SaveTheModels::Role::Builder';

=for security
By default, `_validate_pkg_list` restricts `torch_pkgs` and `extra_pkgs` to
standard ASCII PEP 508 distribution names with optional `[extras]` and version
specifiers (`===`, `==`, `~=`, `!=`, `<=`, `>=`, `<`, `>`). Direct URLs, VCS
references, local filesystem paths, and pip option flags are rejected unless
`trust_config` (`--trust-config`) is explicitly enabled (`SEC-03`).

=cut

# Role::Builder canonical identifier accessor.
sub builder_name ($self) { return 'python_venv'; }

#-----------------------------------------------------------------------------
# Purpose : Compute the target virtual environment directory path.
# Args    : $self     - AI::SaveTheModels::Builder::PythonVenv instance.
#           $spec     - Engine specification object providing `venv_name`.
#           $base_dir - Managed engine base directory.
# Returns : Directory path `<base_dir>/<venv_name || 'venv'>`.
# Throws  : None.
#-----------------------------------------------------------------------------
sub venv_dir ( $self, $spec, $base_dir ) {
    return File::Spec->catdir( $base_dir, $spec->venv_name || 'venv' );
}

#-----------------------------------------------------------------------------
# Purpose : Compute the platform-specific Python interpreter path inside the
#           virtual environment (`Scripts\python.exe` on Windows, `bin/python`
#           on POSIX).
# Args    : $self     - AI::SaveTheModels::Builder::PythonVenv instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Path string to the venv's Python executable.
# Throws  : None.
#-----------------------------------------------------------------------------
sub venv_python ( $self, $spec, $base_dir ) {
    my $vdir = $self->venv_dir( $spec, $base_dir );
    return is_win()
      ? File::Spec->catfile( $vdir, 'Scripts', 'python.exe' )
      : File::Spec->catfile( $vdir, 'bin',     'python' );
}

#-----------------------------------------------------------------------------
# Purpose : Check whether the venv completion stamp exists and its Python
#           interpreter is executable.
# Args    : $self     - AI::SaveTheModels::Builder::PythonVenv instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
# Returns : Boolean (1 if built and executable, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_built ( $self, $spec, $base_dir ) {
    my $vdir = $self->venv_dir( $spec, $base_dir );
    return ( -f File::Spec->catfile( $vdir, '.venv_ok' )
          && is_exe( $self->venv_python( $spec, $base_dir ) ) ) ? 1 : 0;
}

# Security invariant (SEC-03): Enforce standard PEP 508 distribution names/extras/version
# specifiers by default, blocking URL/VCS/local-path pip specs unless --trust-config is set.
my $PEP508_STD_RE
  = qr/\A[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9,._-]+\])?(?:(?:===|==|~=|!=|<=|>=|<|>)[A-Za-z0-9.*+!_,<>=-]+)?\z/a;

#-----------------------------------------------------------------------------
# Purpose : Validate a list of Python package specifications against safe-arg
#           checks and the default PEP 508 allowlist.
# Args    : $pkgs_ref - Optional ArrayRef of package requirement strings.
#           %opts     - Optional named arguments:
#                       trust_config => Bool (allow URL/VCS/local specs if true)
# Returns : List of validated package specification strings.
# Throws  : Dies on unsafe argument bytes or non-PEP-508 specs when untrusted.
#-----------------------------------------------------------------------------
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

# Back-compat wrapper enforcing untrusted (strict PEP 508) validation.
sub _validate_pkgs (@pkgs) {
    return _validate_pkg_list( \@pkgs, trust_config => 0 );
}

#-----------------------------------------------------------------------------
# Purpose : Create an isolated Python venv (via `uv` or `python -m venv`),
#           install validated `torch_pkgs` and `extra_pkgs`, and write `.venv_ok`.
# Args    : $self     - AI::SaveTheModels::Builder::PythonVenv instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory.
#           %opts     - Optional named arguments (`resume`, `retries`, `capture`,
#                       `trust_config`).
# Returns : HashRef with keys `ok`, `skipped`, `id`, `venv_dir`, and `python`
#           (when not skipped).
# Throws  : Dies if package validation fails, neither `python3` nor `python` is
#           found, `index_url` is non-HTTPS, or venv/package install fails.
#-----------------------------------------------------------------------------
sub install ( $self, $spec, $base_dir, %opts ) {
    my $vdir = $self->venv_dir( $spec, $base_dir );

    # Phase 1: Honor --resume stamp and validate package specifications.
    return { ok => 1, skipped => 1, id => $spec->id, venv_dir => $vdir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    my @torch = _validate_pkg_list( $spec->torch_pkgs, trust_config => $opts{trust_config} );
    my @extra = _validate_pkg_list( $spec->extra_pkgs, trust_config => $opts{trust_config} );

    my $use_uv = $spec->use_uv && find_tool('uv');
    my $vpy    = $self->venv_python( $spec, $base_dir );

    # Phase 2: Provision the virtual environment if the interpreter is absent.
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

    # Phase 3: Install PyTorch packages (with optional HTTPS index_url) and extras.
    if (@torch) {
        my @cmd
          = $use_uv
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
        my @cmd
          = $use_uv
          ? ( 'uv', 'pip', 'install', '--python', $vpy, @extra )
          : ( $vpy, '-m', 'pip', 'install', '--upgrade', @extra );
        my $res = run_cmd( \@cmd, retries => $retries, capture => $opts{capture} // 0 );
        die "ERROR: Python extra_pkgs install failed: $res->{stderr}\n" unless $res->{ok};
    }

    # Phase 4: Record venv completion stamp.
    atomic_write_raw( File::Spec->catfile( $vdir, '.venv_ok' ), "ok\n" );
    return { ok => 1, skipped => 0, id => $spec->id, venv_dir => $vdir, python => $vpy };
}

# No-op: Python virtual environments are not archived by this builder.
sub archive ( $self, $spec, $base_dir, %opts ) {
    return;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Builder::PythonVenv - Python virtual environment builder (pip and uv)

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Builder::PythonVenv>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Builder::PythonVenv;

    my $builder = AI::SaveTheModels::Builder::PythonVenv->new;
    my $res     = $builder->install(
        $engine_spec,
        $engines_dir,
        resume       => 1,
        trust_config => 0,
    );
    print "Python interpreter: $res->{python}\n";

=head1 DESCRIPTION

C<AI::SaveTheModels::Builder::PythonVenv> implements
L<AI::SaveTheModels::Role::Builder> for isolated Python virtual environments
(supporting multiple named venvs per configuration via C<venv_name>). It creates
the environment with C<uv venv> (when C<use_uv> is enabled and C<uv> is found)
or C<python3 -m venv> / C<python -m venv>, then installs C<torch_pkgs>
(optionally honoring an HTTPS C<index_url>) and C<extra_pkgs>.

Under default untrusted-config hardening (C<SEC-03>), package entries must
match standard PEP 508 distribution names with optional C<[extras]> and version
specifiers. Direct URLs, VCS references, local filesystem paths, and option
flags are rejected unless C<--trust-config> (C<< trust_config => 1 >>) is set.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $builder->builder_name >>

Returns C<'python_venv'>.

=item C<< $builder->venv_dir( $spec, $base_dir ) >>

Returns C<E<lt>base_dirE<gt>/E<lt>venv_name || 'venv'E<gt>>.

=item C<< $builder->venv_python( $spec, $base_dir ) >>

Returns the expected interpreter path inside the venv
(C<Scripts\python.exe> on Windows, C<bin/python> on POSIX).

=item C<< $builder->is_built( $spec, $base_dir ) >>

Returns C<1> if C<.venv_ok> exists inside C<venv_dir> and C<venv_python> is
executable; C<0> otherwise.

=item C<< $builder->install( $spec, $base_dir, %opts ) >>

Validates package specs, creates the venv if missing, installs C<torch_pkgs>
and C<extra_pkgs> via C<uv pip> or C<python -m pip>, and writes C<.venv_ok>.
Returns a hashref containing C<ok>, C<skipped>, C<id>, C<venv_dir>, and
(when built) C<python>.

=item C<< $builder->archive( $spec, $base_dir, %opts ) >>

No-op; returns C<undef>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing non-standard Python package spec 'E<lt>specE<gt>' (URL, VCS, or local path specs require --trust-config).>

Thrown when C<torch_pkgs> or C<extra_pkgs> contains a URL, VCS, local path, or
non-PEP-508 specifier while C<trust_config> is false (C<SEC-03>).

=item C<ERROR: Neither 'python3' nor 'python' found in PATH.>

Thrown when C<uv> is not used and no system Python interpreter can be found.

=item C<ERROR: uv venv creation failed: ...> / C<ERROR: python -m venv failed: ...>

Thrown when virtual environment creation exits non-zero.

=item C<ERROR: PyTorch install failed: ...> / C<ERROR: Python extra_pkgs install failed: ...>

Thrown when package installation fails after all retries.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Uses C<PATH> indirectly via L<AI::SaveTheModels::Platform/find_tool> to locate
C<uv>, C<python3>, or C<python>. Enforces HTTPS-only C<index_url> via
L<AI::SaveTheModels::Security/assert_https_url>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Spec>.

=item *

CPAN modules: L<Moo>.

=item *

Distribution modules: L<AI::SaveTheModels::Builder::Command>,
L<AI::SaveTheModels::Platform>, L<AI::SaveTheModels::Role::Builder>,
L<AI::SaveTheModels::Security>.

=item *

External tools: C<python3>/C<python> (or optional C<uv>).

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

Does not validate already-installed package versions inside an existing venv
when C<< resume => 1 >> is passed and C<.venv_ok> is present.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENCE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos.

Licensed under the Apache License, Version 2.0 (the "License"); you may not
use this file except in compliance with the License. You may obtain a copy of
the License at L<http://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations under
the License.

=cut

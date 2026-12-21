package AI::SaveTheModels::Builder::Alien;
# ABSTRACT: Lightweight Alien::Base engine adapter (zero hard Alien::* prerequisites)

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Platform qw(is_exe is_win);
use AI::SaveTheModels::Security qw(rel_to_local sanitize_print);

with 'AI::SaveTheModels::Role::Builder';

=for security
Dynamic module loading in `_load_alien_module` is strictly gated to ASCII
package names within the `Alien::*` namespace and loaded via block
`eval { require $mod_file; 1 }` (never string `eval`), preventing arbitrary
Perl module loading or code injection from `ai_config.yaml` (`SEC-04`). When
resolving executables inside `bin_dir`, candidate paths are contained strictly
within each reported directory via `rel_to_local` (`SEC-01`), and Windows
trailing spaces/dots are stripped before rejecting `.bat`/`.cmd` shims
(`SEC-02`).

=cut

# Role::Builder canonical identifier accessor.
sub builder_name ($self) { return 'alien'; }

#-----------------------------------------------------------------------------
# Purpose : Validate and dynamically load an Alien::Base-compatible module
#           declared by `$spec->alien_module`.
# Args    : $self - AI::SaveTheModels::Builder::Alien instance.
#           $spec - Engine specification object providing `id` and `alien_module`.
# Returns : Validated module package name string.
# Throws  : Dies if `alien_module` is missing, unsafe/outside `Alien::*`,
#           not installed, or lacks a `bin_dir` method.
#-----------------------------------------------------------------------------
sub _load_alien_module ( $self, $spec ) {
    my $mod = $spec->alien_module
      or die "ERROR: Engine '" . $spec->id . "' (builder: alien) requires 'alien_module'.\n";
    # Security invariant (SEC-04): Restrict dynamic loading strictly to Alien::* modules
    # with valid ASCII package syntax and block eval + require path (no string eval).
    die "ERROR: Unsafe Alien module name '"
      . sanitize_print($mod)
      . "' (must be in the Alien::* namespace).\n"
      unless !ref($mod)
      && $mod =~ /\AAlien::[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*\z/a
      ;    # /a: ASCII-only identifiers

    ( my $mod_file = "$mod.pm" ) =~ s{::}{/}g;
    local $@;    # Prevent clobbering caller's $@ during optional require probe
    my $ok = eval { require $mod_file; 1 };
    if ( !$ok ) {
        die "ERROR: Alien module '$mod' is not installed. Install it via:\n  cpanm $mod\n";
    }
    if ( !$mod->can('bin_dir') ) {
        die "ERROR: Module '$mod' does not implement Alien::Base bin_dir().\n";
    }
    return $mod;
}

#-----------------------------------------------------------------------------
# Purpose : Locate an executable inside an Alien module's reported `bin_dir()`
#           directories with containment and Windows batch-shim checks.
# Args    : $self        - AI::SaveTheModels::Builder::Alien instance.
#           $spec        - Engine specification object.
#           $binary_name - Optional preferred executable basename override.
# Returns : Contained executable path string, or undef if unavailable.
# Throws  : None (traps module loading and containment errors internally).
#-----------------------------------------------------------------------------
sub resolve_alien_binary ( $self, $spec, $binary_name = undef ) {
    # Phase 1: Load Alien module and gather existing bin_dir() directories.
    my $mod = eval { $self->_load_alien_module($spec) };
    return unless defined $mod;

    my @dirs = grep { defined && length && -d $_ } eval { $mod->bin_dir };
    return unless @dirs;

    # Phase 2: Build ordered candidate basename list (override, spec, exe()).
    my @names;
    push @names, $binary_name  if defined $binary_name  && length $binary_name;
    push @names, $spec->binary if defined $spec->binary && length $spec->binary;
    if ( $mod->can('exe') ) {
        my $e = eval { $mod->exe };
        push @names, $e if !$@ && defined $e && length $e;
    }

    # Phase 3: Probe candidates strictly contained inside each reported bin_dir.
    my @exts = is_win() ? ( '', '.EXE', '.COM' ) : ('');
    for my $d (@dirs) {
        for my $n (@names) {
            for my $ext (@exts) {
             # Security invariant (SEC-01): Contain Alien binary resolution strictly inside bin_dir.
                local $@;
                my $cand = eval { rel_to_local( $d, "$n$ext" ) };
                next if $@ || !defined $cand;
            # Security invariant (SEC-02): Strip Win32 trailing spaces/dots before batch-shim check.
                if ( is_win() ) {
                    ( my $trimmed = $cand ) =~ s/[\s.]+\z//;
                    next if $trimmed =~ /\.(?:bat|cmd)\z/i;
                }
                return $cand if is_exe($cand);
            }
        }
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Check whether the configured Alien module is loadable and reports
#           at least one existing `bin_dir()` directory.
# Args    : $self     - AI::SaveTheModels::Builder::Alien instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory (unused for Alien modules).
# Returns : Boolean (1 if ready, 0 otherwise).
# Throws  : None.
#-----------------------------------------------------------------------------
sub is_built ( $self, $spec, $base_dir ) {
    my $mod = eval { $self->_load_alien_module($spec) };
    return 0 unless defined $mod;
    my @dirs = grep { defined && length && -d $_ } eval { $mod->bin_dir };
    return @dirs ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Verify the Alien module is installed and exposes existing `bin_dir()`
#           directories, returning module metadata.
# Args    : $self     - AI::SaveTheModels::Builder::Alien instance.
#           $spec     - Engine specification object.
#           $base_dir - Managed engine base directory (unused for Alien modules).
#           %opts     - Optional build options (unused by this builder).
# Returns : HashRef with keys `ok`, `skipped`, `id`, `alien_module`, `bin_dirs`.
# Throws  : Dies if module validation/loading fails or no `bin_dir()` exists.
#-----------------------------------------------------------------------------
sub install ( $self, $spec, $base_dir, %opts ) {
    my $mod  = $self->_load_alien_module($spec);
    my @dirs = grep { defined && length && -d $_ } $mod->bin_dir;
    die "ERROR: Alien module '$mod' returned no existing bin_dir().\n"
      unless @dirs;

    return {
        ok           => 1,
        skipped      => 0,
        id           => $spec->id,
        alien_module => $mod,
        bin_dirs     => \@dirs,
    };
}

# No-op: Alien::Base distributions are managed externally via CPAN tooling.
sub archive ( $self, $spec, $base_dir, %opts ) {
    return;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Builder::Alien - Dynamic Alien::Base engine adapter

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Builder::Alien> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Builder::Alien;

    my $builder = AI::SaveTheModels::Builder::Alien->new;
    my $info    = $builder->install( $engine_spec, $engines_dir );
    my $exe     = $builder->resolve_alien_binary( $engine_spec, 'llama-server' );

=head1 DESCRIPTION

C<AI::SaveTheModels::Builder::Alien> connects any installed
L<Alien::Base>-compatible CPAN distribution (for example, C<Alien::LlamaCpp>
or C<Alien::Strata>) to C<ai_config.yaml> via C<builder: alien> and
C<alien_module: ...> without imposing any hard C<Alien::*> prerequisites on
C<AI::SaveTheModels>.

For safety, dynamic loading is strictly limited to valid ASCII package names
under the C<Alien::*> namespace loaded via block C<eval { require $mod_file; 1 }>
(never string C<eval>, C<SEC-04>). Executable lookup strictly contains
resolved candidates inside each reported C<bin_dir()> directory via
L<AI::SaveTheModels::Security/rel_to_local> (C<SEC-01>) and strips Windows
trailing spaces/dots before rejecting C<.bat>/C<.cmd> batch shims (C<SEC-02>).

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $builder->builder_name >>

Returns C<'alien'>.

=item C<< $builder->resolve_alien_binary( $spec, $binary_name = undef ) >>

Attempts to load C<< $spec->alien_module >> and searches its existing
C<bin_dir()> directories for candidate executable names in priority order:
C<$binary_name>, C<< $spec->binary >>, and C<< $mod->exe >> (if defined). On
Windows, probes C<''>, C<'.EXE'>, and C<'.COM'> while rejecting C<.bat> and
C<.cmd> shims even with trailing spaces or dots. Returns the first contained
executable path, or C<undef>.

=item C<< $builder->is_built( $spec, $base_dir ) >>

Returns C<1> if C<< $spec->alien_module >> loads cleanly and reports at least
one existing C<bin_dir()> directory, C<0> otherwise.

=item C<< $builder->install( $spec, $base_dir, %opts ) >>

Validates and loads C<< $spec->alien_module >>, verifies at least one
existing C<bin_dir()> exists, and returns a hashref with C<ok>, C<skipped>,
C<id>, C<alien_module>, and C<bin_dirs>.

=item C<< $builder->archive( $spec, $base_dir, %opts ) >>

No-op; returns C<undef>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Engine 'E<lt>idE<gt>' (builder: alien) requires 'alien_module'.>

Thrown when C<< $spec->alien_module >> is missing or empty.

=item C<ERROR: Unsafe Alien module name 'E<lt>modE<gt>' (must be in the Alien::* namespace).>

Thrown when C<alien_module> is a reference, outside C<Alien::*>, or contains
non-ASCII or malformed package characters (C<SEC-04>).

=item C<ERROR: Alien module 'E<lt>modE<gt>' is not installed. Install it via: ...>

Thrown when C<require> fails for the validated C<Alien::*> module, suggesting
C<cpanm>.

=item C<ERROR: Module 'E<lt>modE<gt>' does not implement Alien::Base bin_dir().>

Thrown when the loaded module does not provide a C<bin_dir> method.

=item C<ERROR: Alien module 'E<lt>modE<gt>' returned no existing bin_dir().>

Thrown by C<install> when none of the paths returned by C<bin_dir()> exist
as directories.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads no environment variables directly. Module discovery uses Perl's
standard C<@INC>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Spec>.

=item *

CPAN modules: L<Moo>.

=item *

Distribution modules: L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Role::Builder>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. On Windows, C<.bat> and C<.cmd> shims inside C<bin_dir()> are
intentionally skipped.

=head1 BUGS AND LIMITATIONS

Does not automatically run C<cpanm> to install missing C<Alien::*> modules;
users must install them separately.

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

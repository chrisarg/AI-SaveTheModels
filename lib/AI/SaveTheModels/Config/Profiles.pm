package AI::SaveTheModels::Config::Profiles;
# ABSTRACT: Bundled File::ShareDir hardware profiles and starter catalog loader

use v5.36;

# VERSION

use File::ShareDir              ();
use Path::Tiny                  qw(path);
use AI::SaveTheModels::Security qw(safe_name);

=for portability
Share-directory resolution must work both for installed CPAN distributions
(via File::ShareDir::dist_dir) and for uninstalled git checkouts / test runs
(`prove -lr t/`). Under SEC-06, this module never falls back to untrusted CWD
`./share`; instead it locates the module's own canonical `realpath` from `%INC`
and walks at most 5 parent directories toward the distribution root. Every
candidate must be a non-symlinked directory containing both sentinel files
`profiles/cpu-only.yaml` and `catalogs/default.yaml`.

=cut

#-----------------------------------------------------------------------------
# Purpose : Verify a candidate share directory is a real (non-symlinked)
#           directory containing expected sentinel profile and catalog files.
# Args    : $cand - Path::Tiny object representing a candidate `share/` path.
# Returns : 1 if valid, 0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _is_valid_share_dir ($cand) {
    # Security invariant (SEC-06): Verify candidate share_dir is a non-symlinked directory
    # containing expected AI::SaveTheModels profiles and starter catalogs.
    return 0 unless defined $cand && !-l "$cand" && $cand->is_dir;
    return $cand->child( 'profiles', 'cpu-only.yaml' )->is_file
      && $cand->child( 'catalogs', 'default.yaml' )->is_file ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Locate the trusted AI::SaveTheModels `share/` directory containing
#           hardware profiles and starter catalogs.
# Args    : $class - Package name.
# Returns : Path::Tiny object pointing to the validated `share/` directory.
# Throws  : Dies if neither File::ShareDir nor a bounded ancestor walk from
#           this module's realpath yields a valid non-symlinked share directory.
#-----------------------------------------------------------------------------
sub share_dir ($class) {
    local $@;    # Do not clobber caller's $@ when probing uninstalled dist_dir
    my $installed = eval { File::ShareDir::dist_dir('AI-SaveTheModels') };
    if ( !$@ && defined $installed && -d $installed ) {
        my $p = path($installed);
        return $p if _is_valid_share_dir($p);
    }

    # Fallback for uninstalled git checkout / prove -lr t/
    # Security invariant (SEC-06): Resolve only from realpath of Profiles.pm (max 5 parent
    # hops to repo root); never fall back to untrusted CWD ./share.
    my $mod_path = $INC{'AI/SaveTheModels/Config/Profiles.pm'};
    if ( defined $mod_path && -f $mod_path ) {
        my $dir = eval { path($mod_path)->realpath } // path($mod_path)->absolute;
        for ( 1 .. 5 ) {
            $dir = $dir->parent;
            my $cand = $dir->child('share');
            return $cand if _is_valid_share_dir($cand);
        }
    }
    die "ERROR: Cannot locate AI::SaveTheModels share directory.\n";
}

#-----------------------------------------------------------------------------
# Purpose : List available bundled hardware profile names (without `.yaml`).
# Args    : $class - Package name.
# Returns : Sorted ArrayRef[Str] of profile base names (empty if dir missing).
# Throws  : Dies if share_dir cannot be located.
#-----------------------------------------------------------------------------
sub list_profiles ($class) {
    my $pdir = $class->share_dir->child('profiles');
    return [] unless $pdir->is_dir;
    my @names = sort map {
        my $b = $_->basename;
        $b =~ s/\.yaml\z//i;
        $b;
    } grep { $_->is_file && $_->basename =~ /\.yaml\z/i } $pdir->children;
    return \@names;
}

#-----------------------------------------------------------------------------
# Purpose : Resolve a validated hardware profile name to its YAML file path.
# Args    : $class - Package name.
#           $name  - Profile name (sanitized via safe_name).
# Returns : Path::Tiny object pointing to `<share>/profiles/<safe>.yaml`.
# Throws  : Dies on unsafe profile name or unknown profile (listing valid ones).
#-----------------------------------------------------------------------------
sub profile_path ( $class, $name ) {
    my $safe = safe_name( $name, 'hardware profile' );
    my $file = $class->share_dir->child( 'profiles', "$safe.yaml" );
    die "ERROR: Unknown hardware profile '$safe'. Available profiles: "
      . join( ', ', @{ $class->list_profiles } ) . "\n"
      unless $file->is_file;
    return $file;
}

#-----------------------------------------------------------------------------
# Purpose : Resolve a validated starter catalog name to its YAML file path.
# Args    : $class - Package name.
#           $name  - Catalog name (default 'default'; sanitized via safe_name).
# Returns : Path::Tiny object pointing to `<share>/catalogs/<safe>.yaml`.
# Throws  : Dies on unsafe catalog name or missing catalog file.
#-----------------------------------------------------------------------------
sub catalog_path ( $class, $name = 'default' ) {
    my $safe = safe_name( $name, 'catalog' );
    my $file = $class->share_dir->child( 'catalogs', "$safe.yaml" );
    die "ERROR: Unknown starter catalog '$safe'.\n" unless $file->is_file;
    return $file;
}

#-----------------------------------------------------------------------------
# Purpose : Concatenate a hardware profile YAML snippet and starter catalog
#           YAML snippet into an initial `ai_config.yaml` document.
# Args    : $class - Package name.
#           %opts  - Optional named arguments:
#                    profile => Str profile name (default 'cpu-only')
#                    catalog => Str catalog name (default 'default')
# Returns : UTF-8 YAML Str ready to write as `ai_config.yaml`.
# Throws  : Dies if the requested profile or catalog name is invalid/missing.
#-----------------------------------------------------------------------------
sub render_init_config ( $class, %opts ) {
    my $profile_name = $opts{profile} // 'cpu-only';
    my $catalog_name = $opts{catalog} // 'default';

    my $profile_yaml = $class->profile_path($profile_name)->slurp_utf8;
    my $catalog_yaml = $class->catalog_path($catalog_name)->slurp_utf8;

    $profile_yaml =~ s/\s+\z/\n/;
    return $profile_yaml . "\n" . $catalog_yaml;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Config::Profiles - Bundled File::ShareDir hardware profiles and starter catalog loader

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Config::Profiles>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Config::Profiles;

    my $profiles = AI::SaveTheModels::Config::Profiles->list_profiles;
    my $yaml     = AI::SaveTheModels::Config::Profiles->render_init_config(
        profile => 'cpu-only',
        catalog => 'default',
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Config::Profiles> locates and renders bundled hardware
profiles (such as NVIDIA CUDA generations, Apple Silicon Metal, AMD/Intel
Vulkan, AMD ROCm, and CPU-only) together with starter model catalogs stored in
the distribution's C<share/> directory.

To prevent current-working-directory hijacking (C<SEC-06>), C<share_dir> never
falls back to C<./share>. It checks L<File::ShareDir/dist_dir> first, and for
uninstalled checkouts walks at most five parent directories upward from the
canonical C<realpath> of C<Profiles.pm> loaded in C<%INC>. Every candidate must
be a non-symlinked directory containing both C<profiles/cpu-only.yaml> and
C<catalogs/default.yaml>.

=head1 ATTRIBUTES

None. All methods are invoked as class methods.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< AI::SaveTheModels::Config::Profiles->share_dir >>

Returns a L<Path::Tiny> object for the validated C<share/> directory. Refuses
symlinked directories and never inspects the process current working directory.

=item C<< AI::SaveTheModels::Config::Profiles->list_profiles >>

Returns a sorted arrayref of available hardware profile names (filenames under
C<share/profiles/> with trailing C<.yaml> stripped).

=item C<< AI::SaveTheModels::Config::Profiles->profile_path($name) >>

Validates C<$name> with L<AI::SaveTheModels::Security/safe_name> and returns
the L<Path::Tiny> path to C<< <share>/profiles/<safe>.yaml >>.

=item C<< AI::SaveTheModels::Config::Profiles->catalog_path($name = 'default') >>

Validates C<$name> with L<AI::SaveTheModels::Security/safe_name> and returns
the L<Path::Tiny> path to C<< <share>/catalogs/<safe>.yaml >>.

=item C<< AI::SaveTheModels::Config::Profiles->render_init_config(%opts) >>

Reads the requested hardware profile (default C<profile =E<gt> 'cpu-only'>) and
starter catalog (default C<catalog =E<gt> 'default'>) as UTF-8 and returns the
combined C<ai_config.yaml> text separated by a blank line.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Cannot locate AI::SaveTheModels share directory.>

Thrown when neither L<File::ShareDir/dist_dir> nor the bounded 5-parent
C<realpath> walk from C<Profiles.pm> locates a valid non-symlinked C<share/>
directory containing C<profiles/cpu-only.yaml> and C<catalogs/default.yaml>.

=item C<ERROR: Unknown hardware profile 'E<lt>nameE<gt>'. Available profiles: ...>

Thrown when the requested profile YAML file does not exist.

=item C<ERROR: Unknown starter catalog 'E<lt>nameE<gt>'.>

Thrown when the requested starter catalog YAML file does not exist.

=item C<ERROR: Unsafe ...>

Thrown by L<AI::SaveTheModels::Security/safe_name> if a profile or catalog
name contains path traversal sequences or disallowed characters.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Bundled assets reside
under C<share/profiles/*.yaml> and C<share/catalogs/*.yaml>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<File::ShareDir>, L<Path::Tiny>.

=item *

Distribution modules: L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. Running directly from an uninstalled source tree nested more
than five directory levels away from its C<share/> directory is intentionally
unsupported by the bounded ancestor walk.

=head1 BUGS AND LIMITATIONS

Profile discovery matches only C<*.yaml> files directly inside
C<share/profiles/>; nested subdirectories are ignored.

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

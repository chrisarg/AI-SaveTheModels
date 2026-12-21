package AI::SaveTheModels::Config::Profiles;
# ABSTRACT: Bundled File::ShareDir hardware profiles and starter catalog loader

use v5.36;

# VERSION

use File::ShareDir ();
use Path::Tiny qw(path);
use AI::SaveTheModels::Security qw(safe_name);

sub _is_valid_share_dir ($cand) {
    # Security invariant (SEC-06): Verify candidate share_dir is a non-symlinked directory
    # containing expected AI::SaveTheModels profiles and starter catalogs.
    return 0 unless defined $cand && !-l "$cand" && $cand->is_dir;
    return $cand->child( 'profiles', 'cpu-only.yaml' )->is_file
      && $cand->child( 'catalogs', 'default.yaml' )->is_file ? 1 : 0;
}

sub share_dir ($class) {
    local $@;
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

sub profile_path ( $class, $name ) {
    my $safe = safe_name( $name, 'hardware profile' );
    my $file = $class->share_dir->child( 'profiles', "$safe.yaml" );
    die "ERROR: Unknown hardware profile '$safe'. Available profiles: "
      . join( ', ', @{ $class->list_profiles } ) . "\n"
      unless $file->is_file;
    return $file;
}

sub catalog_path ( $class, $name = 'default' ) {
    my $safe = safe_name( $name, 'catalog' );
    my $file = $class->share_dir->child( 'catalogs', "$safe.yaml" );
    die "ERROR: Unknown starter catalog '$safe'.\n" unless $file->is_file;
    return $file;
}

sub render_init_config ( $class, %opts ) {
    my $profile_name = $opts{profile} // 'cpu-only';
    my $catalog_name = $opts{catalog} // 'default';

    my $profile_yaml = $class->profile_path($profile_name)->slurp_utf8;
    my $catalog_yaml = $class->catalog_path($catalog_name)->slurp_utf8;

    $profile_yaml =~ s/\s+\z/\n/;
    return $profile_yaml . "\n" . $catalog_yaml;
}

=head1 NAME

AI::SaveTheModels::Config::Profiles - Hardware profile and starter catalog loader

=head1 DESCRIPTION

Resolves bundled hardware profiles (NVIDIA Pascal/Volta/Turing/Ampere/Ada/Blackwell,
Apple Silicon Metal, AMD/Intel Vulkan, AMD ROCm, and CPU-only) and starter
model catalogs from L<File::ShareDir>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

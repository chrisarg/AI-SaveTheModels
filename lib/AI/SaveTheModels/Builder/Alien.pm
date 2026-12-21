package AI::SaveTheModels::Builder::Alien;
# ABSTRACT: Lightweight Alien::Base engine adapter (zero hard Alien::* prerequisites)

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Platform qw(is_exe is_win);
use AI::SaveTheModels::Security qw(rel_to_local sanitize_print);

with 'AI::SaveTheModels::Role::Builder';

sub builder_name ($self) { return 'alien'; }

sub _load_alien_module ( $self, $spec ) {
    my $mod = $spec->alien_module
      or die "ERROR: Engine '" . $spec->id . "' (builder: alien) requires 'alien_module'.\n";
    # Security invariant (SEC-04): Restrict dynamic loading strictly to Alien::* modules
    # with valid ASCII package syntax and block eval + require path (no string eval).
    die "ERROR: Unsafe Alien module name '" . sanitize_print($mod)
      . "' (must be in the Alien::* namespace).\n"
      unless !ref($mod)
      && $mod =~ /\AAlien::[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*\z/a;

    ( my $mod_file = "$mod.pm" ) =~ s{::}{/}g;
    local $@;
    my $ok = eval { require $mod_file; 1 };
    if ( !$ok ) {
        die "ERROR: Alien module '$mod' is not installed. Install it via:\n  cpanm $mod\n";
    }
    if ( !$mod->can('bin_dir') ) {
        die "ERROR: Module '$mod' does not implement Alien::Base bin_dir().\n";
    }
    return $mod;
}

sub resolve_alien_binary ( $self, $spec, $binary_name = undef ) {
    my $mod = eval { $self->_load_alien_module($spec) };
    return unless defined $mod;

    my @dirs = grep { defined && length && -d $_ } eval { $mod->bin_dir };
    return unless @dirs;

    my @names;
    push @names, $binary_name  if defined $binary_name  && length $binary_name;
    push @names, $spec->binary if defined $spec->binary && length $spec->binary;
    if ( $mod->can('exe') ) {
        my $e = eval { $mod->exe };
        push @names, $e if !$@ && defined $e && length $e;
    }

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

sub is_built ( $self, $spec, $base_dir ) {
    my $mod = eval { $self->_load_alien_module($spec) };
    return 0 unless defined $mod;
    my @dirs = grep { defined && length && -d $_ } eval { $mod->bin_dir };
    return @dirs ? 1 : 0;
}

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

sub archive ( $self, $spec, $base_dir, %opts ) {
    return;
}

=head1 NAME

AI::SaveTheModels::Builder::Alien - Dynamic Alien::Base engine adapter

=head1 DESCRIPTION

Connects any installed L<Alien::Base>-compatible CPAN distribution (for
example, C<Alien::LlamaCpp> or C<Alien::Strata>) to C<ai_config.yaml> via
C<builder: alien> and C<alien_module: ...> without imposing any hard
C<Alien::*> prerequisites on C<AI::SaveTheModels>.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

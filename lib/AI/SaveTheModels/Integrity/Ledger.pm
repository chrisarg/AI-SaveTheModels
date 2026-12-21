package AI::SaveTheModels::Integrity::Ledger;
# ABSTRACT: Stat-fingerprint SHA256 verification ledger (.verified_hashes.json)

use v5.36;

# VERSION

use Moo;
use Cwd qw(realpath);
use Digest::SHA ();
use File::Basename qw(basename dirname);
use File::Spec;
use JSON::MaybeXS qw(decode_json encode_json);
use Path::Tiny qw(path);
use Time::HiRes qw(time);
use Types::Standard qw(Bool HashRef Num Str);

use AI::SaveTheModels::Platform qw(is_win);
use AI::SaveTheModels::Security qw(assert_not_symlink atomic_write_raw sysopen_nosymlink_ro);

my @STAT_KEYS = qw(size mtime ctime ino);

has ledger_path => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has entries => (
    is      => 'rw',
    isa     => HashRef,
    lazy    => 1,
    builder => '_build_entries',
);

has dirty => (
    is      => 'rw',
    isa     => Bool,
    default => sub { 0 },
);

has last_flush => (
    is      => 'rw',
    isa     => Num,
    default => sub { time() },
);

sub _canon_key ($file_path) {
    return '' unless defined $file_path && length $file_path;
    my $c = File::Spec->canonpath($file_path);
    if ( is_win() ) {
        $c =~ s{\\}{/}g;
        $c = lc($c);
    }
    return $c;
}

sub _real_key ($file_path) {
    return unless defined $file_path && length $file_path;
    if ( -e $file_path && !-l $file_path ) {
        my $rp = realpath($file_path);
        return _canon_key($rp) if defined $rp;
    }
    my $dir = dirname($file_path);
    if ( -d $dir ) {
        my $rd = realpath($dir);
        if ( defined $rd ) {
            return _canon_key( File::Spec->catfile( $rd, basename($file_path) ) );
        }
    }
    return;
}

sub file_stat_sig ( $self_or_class, $file_path ) {
    return unless defined $file_path && !-l $file_path;
    my @st = stat($file_path) or return;
    return {
        size  => ( $st[7]  // 0 ) + 0,
        mtime => ( $st[9]  // 0 ) + 0,
        ctime => ( $st[10] // 0 ) + 0,
        ino   => ( $st[1]  // 0 ) + 0,
    };
}

sub sha256_file ( $self_or_class, $file_path ) {
    # Security invariant (SEC-11): Open file atomically with O_NOFOLLOW before hashing.
    my $fh  = sysopen_nosymlink_ro($file_path);
    my $sha = Digest::SHA->new(256);
    $sha->addfile($fh);
    close $fh;
    return lc( $sha->hexdigest );
}

sub _read_disk_entries ($self) {
    my $p = $self->ledger_path;
    return {} unless defined $p && length $p && !-l $p && -f $p;
    my $raw = eval {
        my $fh = sysopen_nosymlink_ro($p);
        local $/;
        my $buf = <$fh>;
        close $fh;
        $buf;
    };
    return {} if $@ || !defined $raw || !length $raw;
    my $data = eval { decode_json($raw) };
    return ( !$@ && ref($data) eq 'HASH' ) ? $data : {};
}

sub _build_entries ($self) {
    return $self->_read_disk_entries;
}

sub reload ($self) {
    $self->entries( $self->_read_disk_entries );
    $self->dirty(0);
    return $self->entries;
}

sub get_entry ( $self, $file_path ) {
    return unless defined $file_path && length $file_path;
    my $ent = $self->entries;
    my $ck  = _canon_key($file_path);
    return $ent->{$ck}        if exists $ent->{$ck};
    return $ent->{$file_path} if exists $ent->{$file_path};
    my $rk = _real_key($file_path);
    return $ent->{$rk} if defined $rk && exists $ent->{$rk};
    return;
}

sub is_cached_verified ( $self, $file_path, $expected_sha256 ) {
    return 0 unless defined $expected_sha256 && $expected_sha256 =~ /\A[0-9a-fA-F]{64}\z/;
    my $rec = $self->get_entry($file_path);
    return 0 unless ref($rec) eq 'HASH';
    return 0 unless lc( $rec->{sha256} // '' ) eq lc($expected_sha256);

    my $sig = $self->file_stat_sig($file_path) or return 0;
    for my $k (@STAT_KEYS) {
        return 0 unless defined $rec->{$k} && $rec->{$k} == $sig->{$k};
    }
    return 1;
}

sub record ( $self, $file_path, $sha256 ) {
    my $sig = $self->file_stat_sig($file_path) or return 0;
    my $ck  = _canon_key($file_path);
    my $ent = $self->entries;
    delete $ent->{$file_path} if $file_path ne $ck && exists $ent->{$file_path};
    $ent->{$ck} = {
        %$sig,
        sha256 => lc($sha256),
    };
    $self->dirty(1);
    return 1;
}

sub forget ( $self, $file_path ) {
    return unless defined $file_path && length $file_path;
    my $ent = $self->entries;
    my $ck  = _canon_key($file_path);
    my $rk  = _real_key($file_path);
    my $removed = 0;
    for my $k ( grep { defined && length } ( $ck, $file_path, $rk ) ) {
        if ( exists $ent->{$k} ) {
            delete $ent->{$k};
            $removed++;
        }
    }
    $self->dirty(1) if $removed;
    return $removed;
}

sub prune_paths ( $self, $paths_ref ) {
    my $count = 0;
    for my $p ( @{ $paths_ref // [] } ) {
        $count += ( $self->forget($p) // 0 );
    }
    return $count;
}

sub _dir_prefixes ($dir_path) {
    my @pfxs;
    for my $cand (
        _canon_key($dir_path),
        ( -d $dir_path ? _canon_key( realpath($dir_path) ) : () ),
      )
    {
        next unless defined $cand && length $cand;
        my $trimmed = $cand;
        $trimmed =~ s{[/\\]+\z}{};
        push @pfxs, $trimmed if length $trimmed;
    }
    return @pfxs;
}

sub prune_prefix ( $self, $dir_path ) {
    return 0 unless defined $dir_path && length $dir_path;
    my @pfxs = _dir_prefixes($dir_path);
    return 0 unless @pfxs;

    my $ent     = $self->entries;
    my $removed = 0;
    for my $k ( keys %$ent ) {
        my $nk = _canon_key($k);
        my $rk = _real_key($k);
        my $hit = 0;
        for my $p (@pfxs) {
            for my $probe ( grep { defined } ( $nk, $rk ) ) {
                if (   $probe eq $p
                    || index( $probe, "$p/" ) == 0
                    || index( $probe, "$p\\" ) == 0 )
                {
                    $hit = 1;
                    last;
                }
            }
            last if $hit;
        }
        if ($hit) {
            delete $ent->{$k};
            $removed++;
        }
    }
    $self->dirty(1) if $removed;
    return $removed;
}

sub prune_missing ($self) {
    my $ent     = $self->entries;
    my $removed = 0;
    for my $k ( keys %$ent ) {
        if ( -l $k || !-f $k ) {
            delete $ent->{$k};
            $removed++;
        }
    }
    $self->dirty(1) if $removed;
    return $removed;
}

sub flush ($self) {
    return 0 unless $self->dirty;
    my $p = $self->ledger_path;
    return 0 unless defined $p && length $p;
    atomic_write_raw( $p, encode_json( $self->entries ) );
    $self->dirty(0);
    $self->last_flush( time() );
    return 1;
}

sub flush_if_due ( $self, $interval_sec = 30 ) {
    return 0 unless $self->dirty;
    return 0 if ( time() - $self->last_flush ) < $interval_sec;
    return $self->flush;
}

=head1 NAME

AI::SaveTheModels::Integrity::Ledger - Cached SHA256 stat-fingerprint ledger

=head1 DESCRIPTION

Persists canonicalized C<(size, mtime, ctime, ino, sha256)> fingerprints in
C<.verified_hashes.json> so resumed downloads fast-skip unchanged verified
weights while supporting prefix/missing-file pruning during model removal.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

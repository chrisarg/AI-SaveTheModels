package AI::SaveTheModels::Integrity::Ledger;
# ABSTRACT: Stat-fingerprint SHA256 verification ledger (.verified_hashes.json)

use v5.36;

# VERSION

use Moo;
use Digest::SHA ();
use JSON::MaybeXS qw(decode_json encode_json);
use Path::Tiny qw(path);
use Time::HiRes qw(time);
use Types::Standard qw(Bool HashRef Num Str);

use AI::SaveTheModels::Security qw(assert_not_symlink atomic_write_raw);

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
    assert_not_symlink($file_path);
    die "ERROR: Cannot hash missing or non-regular file '$file_path'\n"
      unless defined $file_path && -f $file_path;
    my $sha = Digest::SHA->new(256);
    $sha->addfile( $file_path, 'b' );
    return lc( $sha->hexdigest );
}

sub _build_entries ($self) {
    my $p = $self->ledger_path;
    return {} unless defined $p && length $p && !-l $p && -f $p;
    my $raw = eval { path($p)->slurp_raw };
    return {} if $@ || !defined $raw || !length $raw;
    my $data = eval { decode_json($raw) };
    return ( !$@ && ref($data) eq 'HASH' ) ? $data : {};
}

sub is_cached_verified ( $self, $file_path, $expected_sha256 ) {
    return 0 unless defined $expected_sha256 && $expected_sha256 =~ /\A[0-9a-fA-F]{64}\z/;
    my $rec = $self->entries->{$file_path};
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
    $self->entries->{$file_path} = {
        %$sig,
        sha256 => lc($sha256),
    };
    $self->dirty(1);
    return 1;
}

sub forget ( $self, $file_path ) {
    if ( exists $self->entries->{$file_path} ) {
        delete $self->entries->{$file_path};
        $self->dirty(1);
    }
    return;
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

Persists verified C<(size, mtime, ctime, ino, sha256)> fingerprints in
C<.verified_hashes.json> so resumed downloads fast-skip unchanged verified
weights while automatically invalidating entries if a file or upstream hash
changes.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

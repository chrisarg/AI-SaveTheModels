package AI::SaveTheModels::Integrity::Ledger;
# ABSTRACT: Stat-fingerprint SHA256 verification ledger (.verified_hashes.json)

use v5.36;

# VERSION

use Moo;
use Cwd            qw(realpath);
use Digest::SHA    ();
use File::Basename qw(basename dirname);
use File::Spec;
use JSON::MaybeXS   qw(decode_json encode_json);
use Path::Tiny      qw(path);
use Time::HiRes     qw(time);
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
    default => sub {0},
);

has last_flush => (
    is      => 'rw',
    isa     => Num,
    default => sub { time() },
);

=for concurrency
The ledger file (`.verified_hashes.json`) is lazily loaded on first access,
mutated in memory behind a `dirty` flag, and persisted atomically through
`atomic_write_raw` during `flush` or throttled `flush_if_due` calls. Callers
coordinating multiple processes (such as `Transfer::Pool`) MUST hold
`.stm.lock` and invoke `reload` before mutating entries so concurrent updates
are never overwritten with stale in-memory state. All keys are canonicalized
(forward slashes and lowercased on Win32) with `realpath` fallback lookups so
entries survive relative vs. absolute path invocations.

=cut

#-----------------------------------------------------------------------------
# Purpose : Canonicalize a path for use as a stable ledger hash key.
# Args    : $file_path - Raw filesystem path string.
# Returns : Canonicalized path string (forward-slashed and lowercased on
#           Win32), or empty string if undefined/empty.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _canon_key ($file_path) {
    return '' unless defined $file_path && length $file_path;
    my $c = File::Spec->canonpath($file_path);
    if ( is_win() ) {
        $c =~ s{\\}{/}g;
        $c = lc($c);
    }
    return $c;
}

#-----------------------------------------------------------------------------
# Purpose : Resolve a canonicalized realpath key for a file or its parent dir.
# Args    : $file_path - Raw filesystem path string.
# Returns : Canonicalized realpath key, or undef when resolution is not
#           possible (e.g. symlink target or missing directory).
# Throws  : None.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Capture a non-symlink file's stat fingerprint for cache matching.
# Args    : $self_or_class - Object instance or class name.
#           $file_path     - Path to inspect (symlinks are rejected).
# Returns : HashRef with numeric keys (size, mtime, ctime, ino), or undef if
#           the path is undefined, a symlink, or cannot be stat'd.
# Throws  : None.
#-----------------------------------------------------------------------------
sub file_stat_sig ( $self_or_class, $file_path ) {
    return unless defined $file_path && !-l $file_path;
    my @st = stat($file_path) or return;
    return {
        size  => ( $st[7]  // 0 ) + 0,    # Coerce stat slots to JSON numbers
        mtime => ( $st[9]  // 0 ) + 0,
        ctime => ( $st[10] // 0 ) + 0,
        ino   => ( $st[1]  // 0 ) + 0,
    };
}

#-----------------------------------------------------------------------------
# Purpose : Compute the lowercase hex SHA256 digest of a regular file.
# Args    : $self_or_class - Object instance or class name.
#           $file_path     - Regular non-symlink file path to hash.
# Returns : 64-character lowercase hexadecimal SHA256 digest string.
# Throws  : Dies via sysopen_nosymlink_ro on symlinks, non-regular files, or
#           open errors.
#-----------------------------------------------------------------------------
sub sha256_file ( $self_or_class, $file_path ) {
    # Security invariant (SEC-11): Open file atomically with O_NOFOLLOW before hashing.
    my $fh  = sysopen_nosymlink_ro($file_path);
    my $sha = Digest::SHA->new(256);
    $sha->addfile($fh);
    close $fh;
    return lc( $sha->hexdigest );
}

#-----------------------------------------------------------------------------
# Purpose : Read and decode the JSON ledger file from disk safely.
# Args    : $self - AI::SaveTheModels::Integrity::Ledger instance.
# Returns : HashRef of ledger entries, or empty HashRef on missing, symlink,
#           unreadable, or malformed JSON files.
# Throws  : None (traps open/decode failures and returns {}).
#-----------------------------------------------------------------------------
sub _read_disk_entries ($self) {
    my $p = $self->ledger_path;
    return {} unless defined $p && length $p && !-l $p && -f $p;
    my $raw = eval {
        my $fh = sysopen_nosymlink_ro($p);
        local $/;    # Slurp entire ledger buffer
        my $buf = <$fh>;
        close $fh;
        $buf;
    };
    return {} if $@ || !defined $raw || !length $raw;
    my $data = eval { decode_json($raw) };
    return ( !$@ && ref($data) eq 'HASH' ) ? $data : {};
}

# Lazy builder delegating initial entry load to _read_disk_entries.
sub _build_entries ($self) {
    return $self->_read_disk_entries;
}

#-----------------------------------------------------------------------------
# Purpose : Discard in-memory entries and reload fresh state from disk.
# Args    : $self - AI::SaveTheModels::Integrity::Ledger instance.
# Returns : HashRef of newly loaded entries (resets dirty flag to 0).
# Throws  : None.
#-----------------------------------------------------------------------------
sub reload ($self) {
    $self->entries( $self->_read_disk_entries );
    $self->dirty(0);
    return $self->entries;
}

#-----------------------------------------------------------------------------
# Purpose : Look up a ledger entry by canonical, exact, or realpath key.
# Args    : $self      - AI::SaveTheModels::Integrity::Ledger instance.
#           $file_path - Path to query.
# Returns : Entry HashRef if found, otherwise undef.
# Throws  : None.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Check whether a file matches a cached SHA256 and stat fingerprint.
# Args    : $self            - AI::SaveTheModels::Integrity::Ledger instance.
#           $file_path       - Local path to validate.
#           $expected_sha256 - Expected 64-hex SHA256 digest.
# Returns : 1 if hash and all stat fields (size, mtime, ctime, ino) match,
#           otherwise 0.
# Throws  : None.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Record a verified SHA256 digest and current stat fingerprint.
# Args    : $self      - AI::SaveTheModels::Integrity::Ledger instance.
#           $file_path - Verified non-symlink file path.
#           $sha256    - Verified SHA256 hex digest (stored lowercased).
# Returns : 1 if recorded and marked dirty, 0 if file cannot be stat'd or is a
#           symlink.
# Throws  : None.
#-----------------------------------------------------------------------------
sub record ( $self, $file_path, $sha256 ) {
    my $sig = $self->file_stat_sig($file_path) or return 0;
    my $ck  = _canon_key($file_path);
    my $ent = $self->entries;
    delete $ent->{$file_path} if $file_path ne $ck && exists $ent->{$file_path};
    $ent->{$ck} = { %$sig, sha256 => lc($sha256), };
    $self->dirty(1);
    return 1;
}

#-----------------------------------------------------------------------------
# Purpose : Remove any ledger entries matching a file's key variants.
# Args    : $self      - AI::SaveTheModels::Integrity::Ledger instance.
#           $file_path - Path whose canonical/raw/realpath entries to delete.
# Returns : Count of deleted keys, or undef if $file_path is undefined/empty.
# Throws  : None.
#-----------------------------------------------------------------------------
sub forget ( $self, $file_path ) {
    return unless defined $file_path && length $file_path;
    my $ent     = $self->entries;
    my $ck      = _canon_key($file_path);
    my $rk      = _real_key($file_path);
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

#-----------------------------------------------------------------------------
# Purpose : Forget ledger entries for a batch of file paths.
# Args    : $self      - AI::SaveTheModels::Integrity::Ledger instance.
#           $paths_ref - ArrayRef of file paths to prune (undef treated as []).
# Returns : Total number of removed ledger keys.
# Throws  : None.
#-----------------------------------------------------------------------------
sub prune_paths ( $self, $paths_ref ) {
    my $count = 0;
    for my $p ( @{ $paths_ref // [] } ) {
        $count += ( $self->forget($p) // 0 );
    }
    return $count;
}

#-----------------------------------------------------------------------------
# Purpose : Collect trimmed canonical and realpath prefixes for a directory.
# Args    : $dir_path - Directory path string.
# Returns : List of non-empty prefix strings with trailing slashes removed.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _dir_prefixes ($dir_path) {
    my @pfxs;
    for
      my $cand ( _canon_key($dir_path), ( -d $dir_path ? _canon_key( realpath($dir_path) ) : () ), )
    {
        next unless defined $cand && length $cand;
        my $trimmed = $cand;
        $trimmed =~ s{[/\\]+\z}{};
        push @pfxs, $trimmed if length $trimmed;
    }
    return @pfxs;
}

#-----------------------------------------------------------------------------
# Purpose : Remove all ledger entries residing under a directory prefix.
# Args    : $self     - AI::SaveTheModels::Integrity::Ledger instance.
#           $dir_path - Directory path whose subtree entries should be pruned.
# Returns : Count of removed ledger entries.
# Throws  : None.
#-----------------------------------------------------------------------------
sub prune_prefix ( $self, $dir_path ) {
    return 0 unless defined $dir_path && length $dir_path;
    my @pfxs = _dir_prefixes($dir_path);
    return 0 unless @pfxs;

    my $ent     = $self->entries;
    my $removed = 0;
    for my $k ( keys %$ent ) {
        my $nk  = _canon_key($k);
        my $rk  = _real_key($k);
        my $hit = 0;
        for my $p (@pfxs) {
            for my $probe ( grep {defined} ( $nk, $rk ) ) {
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

#-----------------------------------------------------------------------------
# Purpose : Remove ledger entries whose paths are missing or now symlinks.
# Args    : $self - AI::SaveTheModels::Integrity::Ledger instance.
# Returns : Count of removed ledger entries.
# Throws  : None.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Persist dirty ledger entries atomically to ledger_path as JSON.
# Args    : $self - AI::SaveTheModels::Integrity::Ledger instance.
# Returns : 1 if flushed to disk, 0 if clean or ledger_path is empty.
# Throws  : Propagates write/rename errors from atomic_write_raw.
#-----------------------------------------------------------------------------
sub flush ($self) {
    return 0 unless $self->dirty;
    my $p = $self->ledger_path;
    return 0 unless defined $p && length $p;
    atomic_write_raw( $p, encode_json( $self->entries ) );
    $self->dirty(0);
    $self->last_flush( time() );
    return 1;
}

#-----------------------------------------------------------------------------
# Purpose : Flush dirty ledger entries only if interval_sec has elapsed.
# Args    : $self         - AI::SaveTheModels::Integrity::Ledger instance.
#           $interval_sec - Minimum seconds between flushes (default 30).
# Returns : 1 if flushed, 0 otherwise.
# Throws  : Propagates write/rename errors from flush().
#-----------------------------------------------------------------------------
sub flush_if_due ( $self, $interval_sec = 30 ) {
    return 0 unless $self->dirty;
    return 0 if ( time() - $self->last_flush ) < $interval_sec;
    return $self->flush;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Integrity::Ledger - Cached SHA256 stat-fingerprint ledger

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Integrity::Ledger>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Integrity::Ledger;

    my $ledger = AI::SaveTheModels::Integrity::Ledger->new(
        ledger_path => '/var/lib/models/.verified_hashes.json',
    );

    my $sha = AI::SaveTheModels::Integrity::Ledger->sha256_file($file);
    $ledger->record( $file, $sha );
    $ledger->flush;

    if ( $ledger->is_cached_verified( $file, $sha ) ) {
        # Safe fast-skip during resumable transfers
    }

=head1 DESCRIPTION

C<AI::SaveTheModels::Integrity::Ledger> persists canonicalized
C<(size, mtime, ctime, ino, sha256)> stat fingerprints in
C<.verified_hashes.json> so resumable transfers can fast-skip unchanged
previously verified files without re-hashing multi-gigabyte weights.

Files opened for hashing or ledger reads are opened atomically with
C<O_NOFOLLOW> via L<AI::SaveTheModels::Security/sysopen_nosymlink_ro>, and
writes are persisted atomically via
L<AI::SaveTheModels::Security/atomic_write_raw>.

=head1 ATTRIBUTES

=over 4

=item C<ledger_path>

Required read-only filesystem path to the JSON ledger file.

=item C<entries>

Lazy read-write hashref mapping canonicalized file paths to fingerprint
records (C<size>, C<mtime>, C<ctime>, C<ino>, C<sha256>).

=item C<dirty>

Boolean tracking whether in-memory mutations have not yet been flushed to
disk. Defaults to C<0>.

=item C<last_flush>

Floating-point epoch timestamp of the most recent flush (or construction).
Defaults to C<Time::HiRes::time()>.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< file_stat_sig($file_path) >>

Class or instance method returning a hashref of numeric C<size>, C<mtime>,
C<ctime>, and C<ino> values for a regular non-symlink file, or C<undef>.

=item C<< sha256_file($file_path) >>

Class or instance method computing the lowercase 64-hex SHA256 digest of
C<$file_path> after opening it atomically with C<O_NOFOLLOW>.

=item C<< $ledger->reload >>

Replaces in-memory C<entries> with fresh state read from disk and resets
C<dirty> to C<0>.

=item C<< $ledger->get_entry($file_path) >>

Looks up an entry by canonical path, raw path, or resolved C<realpath>.

=item C<< $ledger->is_cached_verified( $file_path, $expected_sha256 ) >>

Returns C<1> if C<$expected_sha256> matches the cached digest and all four
stat fingerprint fields match the file on disk.

=item C<< $ledger->record( $file_path, $sha256 ) >>

Stores a lowercased SHA256 digest with the file's current stat signature and
marks the ledger dirty.

=item C<< $ledger->forget($file_path) >>

Removes canonical, raw, and C<realpath> key variants for C<$file_path>.

=item C<< $ledger->prune_paths($paths_ref) >>

Calls C<forget> for every path in C<$paths_ref> and returns the total removed
key count.

=item C<< $ledger->prune_prefix($dir_path) >>

Deletes all entries nested inside C<$dir_path> (matching canonical and
C<realpath> prefixes).

=item C<< $ledger->prune_missing >>

Deletes all entries whose paths are missing or have been replaced by symlinks.

=item C<< $ledger->flush >>

Atomically writes dirty entries to C<ledger_path> and updates C<last_flush>.

=item C<< $ledger->flush_if_due( $interval_sec = 30 ) >>

Calls C<flush> only when C<dirty> is true and at least C<$interval_sec>
seconds have elapsed since C<last_flush>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Refusing symlink ...> / open errors

Thrown by L<AI::SaveTheModels::Security/sysopen_nosymlink_ro> in
C<sha256_file> if the target path is a symlink, special file, or unreadable.

=item Write/rename errors from C<atomic_write_raw>

Propagated from C<flush> if C<ledger_path> cannot be written or replaced
atomically.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables. The backing ledger location is
supplied explicitly via the C<ledger_path> attribute (typically
C<E<lt>models_dirE<gt>/.verified_hashes.json>).

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Cwd>, L<Digest::SHA>, L<File::Basename>, L<File::Spec>,
L<Time::HiRes>.

=item *

CPAN modules: L<JSON::MaybeXS>, L<Moo>, L<Path::Tiny> (imported),
L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. On Windows (C<is_win()>), path separators are normalized to
forward slashes and keys are lowercased for case-insensitive matching.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

Malformed, unreadable, or symlinked ledger files are silently treated as an
empty hashref on load so transfers can recover rather than aborting.

=item *

Stat-fingerprint caching is designed for fast-skipping during transfers; deep
integrity audits (L<AI::SaveTheModels::Integrity::Auditor>) intentionally
bypass the ledger.

=back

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

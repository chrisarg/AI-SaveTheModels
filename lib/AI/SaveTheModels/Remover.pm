package AI::SaveTheModels::Remover;
# ABSTRACT: Safe two-phase planner and executor for model, quant, part, orphan, and engine removal

use v5.36;

# VERSION

use Moo;
use Cwd            qw(realpath);
use Errno          qw(ENOENT);
use File::Basename qw(basename dirname);
use File::Find     qw(find);
use File::Spec;
use JSON::MaybeXS   qw(decode_json encode_json);
use Path::Tiny      qw(path);
use Types::Standard qw(InstanceOf Maybe Str);

use AI::SaveTheModels::Catalog::Installed;
use AI::SaveTheModels::Config::Loader;
use AI::SaveTheModels::Integrity::Ledger;
use AI::SaveTheModels::Platform qw(is_win with_locks);
use AI::SaveTheModels::Security qw(
  assert_not_symlink
  atomic_write_raw
  compile_regex
  file_size_nosymlink
  safe_name
  sanitize_print
);
use AI::SaveTheModels::Types qw(SafeEngineId);

has base_dir => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has models_dir => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has config_file => (
    is      => 'ro',
    isa     => Str,
    default => sub {'ai_config.yaml'},
);

has schema => (
    is      => 'ro',
    isa     => Maybe [ InstanceOf ['AI::SaveTheModels::Config::Schema'] ],
    default => sub {undef},
);

=for security
All deletions enforce strict canonical containment inside `models_dir`,
`base_dir`, or `archives/` via `_assert_strictly_inside`, which rejects
top-level symlinks, root self-deletion, `..` traversal, and any intermediate
symlink component from root down to the target. Engine removals additionally
pass `_assert_engine_disjoint` so a misconfigured ID or `venv_name` can never
overlap `models_dir`, `config_file`, or `archives/` (unless `--include-archives`
explicitly scopes an archive file). Recursive unlinking uses single-pass
`_delete_dir_anchored`: `lstat` immediately precedes every unlink/chmod/opendir
decision, symlinks are unlinked without recursing or calling `chmod`, and
POSIX `rmdir` checks `(dev, ino)` equality before and after descending.

=cut

=for concurrency
`plan()` is strictly read-only: it allocates no lockfiles, creates no
directories, and mutates neither disk nor YAML/JSON state. `execute()`
likewise returns early as a pure no-op when there are no disk items or
metadata cleanups. When mutations are required, `execute()` acquires sorted
canonical advisory locks via `with_locks` (`.stm.lock` and/or
`.stm.base.lock`), installs signal handlers with localized `($!, $^E)` to
finish cleanly between targets, deletes files FIRST so cleanup succeeds even
on `ENOSPC` volumes, then reloads and flushes `.verified_hashes.json`,
`.installed_catalog.json`, `engines_manifest.json`, and (only for models and
engines with zero disk errors and no interruption) `ai_config.yaml`.

=cut

#-----------------------------------------------------------------------------
# Purpose : Canonicalize an existing or not-yet-existing path by resolving the
#           nearest existing ancestor via realpath and reattaching missing tail
#           segments (normalizing slashes, Win32 //?/ prefixes, and case).
# Args    : $p - Filesystem path string.
# Returns : Normalized canonical path string, or undef if empty/unresolvable.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _norm_real ($p) {
    return unless defined $p && length $p;
    # Walk upward until an existing entry (or symlink) can be passed to realpath.
    my $check = $p;
    my @tail;
    while ( !-e $check && !-l $check ) {
        my $parent = dirname($check);
        last if $parent eq $check;
        unshift @tail, basename($check);
        $check = $parent;
    }
    my $rp = ( -e $check ) ? realpath($check) : File::Spec->rel2abs($check);
    return unless defined $rp;
    my $full = @tail ? File::Spec->catfile( $rp, @tail ) : $rp;
    if ( is_win() ) {
        $full =~ s{\\}{/}g;
        $full =~ s{\A//\?/unc/}{//}i;    # Strip Win32 extended-length UNC prefix
        $full =~ s{\A//\?/}{};           # Strip Win32 extended-length drive prefix
        $full =~ s{([^:])/+\z}{$1};
        $full = lc($full);
    }
    else {
        $full =~ s{(.)/+\z}{$1};
    }
    return $full;
}

#-----------------------------------------------------------------------------
# Purpose : Determine whether two paths are equal or one is an ancestor of the
#           other after canonical normalization.
# Args    : $p1, $p2 - Filesystem path strings.
# Returns : 1 if paths overlap, 0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _paths_overlap ( $p1, $p2 ) {
    my $r1 = _norm_real($p1);
    my $r2 = _norm_real($p2);
    return 0 unless defined $r1 && defined $r2;
    return 1 if $r1 eq $r2;
    my $pfx1 = ( $r1 =~ m{/\z} ) ? $r1 : "$r1/";
    my $pfx2 = ( $r2 =~ m{/\z} ) ? $r2 : "$r2/";
    return ( index( $r2, $pfx1 ) == 0 || index( $r1, $pfx2 ) == 0 ) ? 1 : 0;
}

#-----------------------------------------------------------------------------
# Purpose : Assert that $target_path lies strictly inside $root_dir with no
#           traversal segments or symlink components anywhere along the path.
# Args    : $root_dir    - Trusted containment root directory.
#           $target_path - Candidate deletion path.
#           $label       - Human-readable target label for error diagnostics.
# Returns : $target_path on success.
# Throws  : Dies if target is a symlink, equals root, escapes root, contains
#           '..', or traverses any intermediate symlink component.
#-----------------------------------------------------------------------------
sub _assert_strictly_inside ( $root_dir, $target_path, $label = 'target' ) {
    assert_not_symlink($target_path);

    my $r_root   = _norm_real($root_dir);
    my $r_target = _norm_real($target_path);
    die "ERROR: Cannot resolve canonical path for $label '$target_path'.\n"
      unless defined $r_root && defined $r_target;

    my $pfx = ( $r_root =~ m{/\z} ) ? $r_root : "$r_root/";
    die "ERROR: Refusing to delete root directory '$root_dir' itself.\n"
      if $r_target eq $r_root;
    die "ERROR: Resolved $label '$target_path' escapes root '$root_dir'.\n"
      unless index( $r_target, $pfx ) == 0;

    # Walk intermediate segments from $root_dir down to $target_path to block symlink hops
    my $rel
      = File::Spec->abs2rel( File::Spec->rel2abs($target_path), File::Spec->rel2abs($root_dir) );
    my @segs = grep { length && $_ ne '.' } split m{[\\/]}, $rel;
    my $cur  = $root_dir;
    for my $s (@segs) {
        die "ERROR: Traversal segment in $label '$target_path'.\n" if $s eq '..';
        $cur = File::Spec->catfile( $cur, $s );
        die "ERROR: Refusing symlink component '$cur'.\n" if -l $cur;
    }

    return $target_path;
}

#-----------------------------------------------------------------------------
# Purpose : Guard engine/venv deletions from overlapping models_dir,
#           config_file, or (unless allow_archives => 1) archives/.
# Args    : $self        - AI::SaveTheModels::Remover instance.
#           $target_path - Candidate engine or archive deletion path.
#           $engine_id   - Engine identifier for error messages.
#           %opts        - Optional allow_archives => Bool.
# Returns : 1 when disjoint from all protected paths.
# Throws  : Dies if $target_path overlaps any protected path.
#-----------------------------------------------------------------------------
sub _assert_engine_disjoint ( $self, $target_path, $engine_id, %opts ) {
    my $archive_dir = File::Spec->catdir( $self->base_dir, 'archives' );
    my @checks = ( [ 'models_dir', $self->models_dir ], [ 'config_file', $self->config_file ], );
    push @checks, [ 'archives', $archive_dir ] unless $opts{allow_archives};

    for my $protected (@checks) {
        my ( $pname, $ppath ) = @$protected;
        next unless defined $ppath && length $ppath;
        if ( _paths_overlap( $target_path, $ppath ) ) {
            die "ERROR: Refusing engine '$engine_id' deletion: target '$target_path' "
              . "overlaps protected $pname '$ppath'.\n";
        }
    }
    return 1;
}

#-----------------------------------------------------------------------------
# Purpose : Count files and regular-file bytes beneath $target without
#           following symlinks.
# Args    : $target - File, symlink, or directory path.
# Returns : List ($bytes, $file_count).
# Throws  : None.
#-----------------------------------------------------------------------------
sub _measure_tree ($target) {
    if ( -l $target ) {
        return ( 0, 1 );
    }
    if ( -f $target ) {
        return ( ( -s $target // 0 ) + 0, 1 );    # Numeric coercion for clean JSON encoding
    }
    return ( 0, 0 ) unless -d $target;

    my ( $bytes, $files ) = ( 0, 0 );
    find(
        {   no_chdir => 1,
            wanted   => sub {
                my $p = $File::Find::name;
                if ( -l $p ) {
                    $File::Find::prune = 1;
                    $files++;
                    return;
                }
                if ( -f $p ) {
                    $bytes += ( -s _ // 0 );    # Reuse stat buffer from -f test
                    $files++;
                }
            },
        },
        $target
    );
    return ( $bytes, $files );
}

# Strip GGUF shard suffix (-00001-of-00003) and case-fold for shard grouping.
sub _shard_base ($path) {
    my $norm = File::Spec->canonpath($path);
    $norm =~ s{-\d{4,5}-of-\d{4,5}(?=\.gguf\z)}{}i;
    return lc($norm);
}

#-----------------------------------------------------------------------------
# Purpose : Identify auxiliary multimodal/FLUX files (mmproj, VAE, CLIP, T5)
#           that must be preserved during --quant / --keep-default-quant.
# Args    : $file_path  - Candidate GGUF/weight file path.
#           $model_spec - Optional Config::ModelSpec instance.
#           $cat_entry  - Optional .installed_catalog.json entry HashRef.
# Returns : 1 if file is a protected auxiliary weight, 0 otherwise.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _is_protected_aux_file ( $file_path, $model_spec, $cat_entry ) {
    my $base = basename($file_path);
    return 1 if $base =~ /mmproj/i;
    if ( defined $model_spec && defined $model_spec->mmproj && length $model_spec->mmproj ) {
        my $mm_qr = eval { compile_regex( 'mmproj', $model_spec->mmproj ) };
        return 1 if defined $mm_qr && $file_path =~ $mm_qr;
    }
    return 1 if $base =~ /\A(?:ae\.safetensors|clip_l\.safetensors|t5xxl.*\.gguf)\z/i;

    if ( ref($cat_entry) eq 'HASH' ) {
        for my $k (qw(mmproj vae clip_l t5xxl)) {
            my $ap = $cat_entry->{$k};
            next unless defined $ap && length $ap;
            return 1 if File::Spec->canonpath($ap) eq File::Spec->canonpath($file_path);
        }
    }
    return 0;
}

#-----------------------------------------------------------------------------
# Purpose : List sorted non-symlink primary GGUF files in a model directory,
#           excluding protected auxiliary weights (mmproj, t5xxl, etc.).
# Args    : $m_dir      - Model directory path.
#           $model_spec - Optional Config::ModelSpec instance.
#           $cat_entry  - Optional .installed_catalog.json entry HashRef.
# Returns : ArrayRef of canonical GGUF file paths (empty if dir missing).
# Throws  : None.
#-----------------------------------------------------------------------------
sub _list_primary_ggufs ( $m_dir, $model_spec = undef, $cat_entry = undef ) {
    return [] unless defined $m_dir && -d $m_dir && !-l $m_dir;
    my @ggufs;
    find(
        {   no_chdir => 1,
            wanted   => sub {
                my $p = $File::Find::name;
                if ( -l $p ) {
                    $File::Find::prune = 1;
                    return;
                }
                return unless -f $p && $p =~ /\.gguf\z/i;
                return if _is_protected_aux_file( $p, $model_spec, $cat_entry );
                push @ggufs, File::Spec->canonpath($p);
            },
        },
        $m_dir
    );
    @ggufs = sort @ggufs;
    return \@ggufs;
}

# Return cached schema or load config_file only if it exists on disk.
sub _load_schema_optional ($self) {
    return $self->schema if defined $self->schema;
    return unless defined $self->config_file && -f $self->config_file;
    return AI::SaveTheModels::Config::Loader->load_file( $self->config_file );
}

# Return cached schema or require config_file to exist and parse cleanly.
sub _load_schema_required ($self) {
    return $self->schema if defined $self->schema;
    return AI::SaveTheModels::Config::Loader->load_file( $self->config_file );
}

#-----------------------------------------------------------------------------
# Purpose : Phase 1 (read-only) planner resolving target models, quants,
#           .part files, orphans, engines, venvs, build trees, and archives
#           without touching locks or modifying disk/config state.
# Args    : $self - AI::SaveTheModels::Remover instance.
#           %opts - Named selectors: models, tiers, engines, quant,
#                   keep_default_quant, parts, orphans, build_only,
#                   include_archives, from_config.
# Returns : Plan HashRef containing items, total_bytes, total_files,
#           whole_model_ids, partial_model_ids, from_config, config_model_ids,
#           config_engine_ids, archive_manifest_engine_ids, include_archives,
#           not_found, external_notices, and warnings.
# Throws  : Dies on invalid/conflicting flags, unsafe IDs, shared venv
#           conflicts, symlink targets, or containment violations.
#-----------------------------------------------------------------------------
sub plan ( $self, %opts ) {
    my @models   = grep { defined && length } @{ $opts{models}  // [] };
    my @tiers    = grep { defined && length } @{ $opts{tiers}   // [] };
    my @engines  = grep { defined && length } @{ $opts{engines} // [] };
    my $quant    = $opts{quant};
    my $keep_def = $opts{keep_default_quant} ? 1 : 0;
    my $parts    = $opts{parts}              ? 1 : 0;
    my $orphans  = $opts{orphans}            ? 1 : 0;
    my $bld_only = $opts{build_only}         ? 1 : 0;
    my $inc_arch = $opts{include_archives}   ? 1 : 0;
    my $from_cfg = $opts{from_config}        ? 1 : 0;

    die "ERROR: Specify at least one target to remove "
      . "(--models, --tiers, --engines, --parts, or --orphans).\n"
      unless @models || @tiers || @engines || $parts || $orphans;

    die "ERROR: --quant and --keep-default-quant are mutually exclusive.\n"
      if ( defined $quant && length $quant ) && $keep_def;

    die "ERROR: --quant / --keep-default-quant requires --models or --tiers.\n"
      if ( ( defined $quant && length $quant ) || $keep_def ) && !( @models || @tiers );

    die "ERROR: --build-only requires --engines.\n"
      if $bld_only && !@engines;

    die "ERROR: --include-archives requires --engines.\n"
      if $inc_arch && !@engines;

    die "ERROR: --build-only and --include-archives cannot be combined.\n"
      if $bld_only && $inc_arch;

    die "ERROR: --from-config cannot be combined with partial deletions "
      . "(--quant, --keep-default-quant, --parts, or --build-only).\n"
      if $from_cfg && ( ( defined $quant && length $quant ) || $keep_def || $parts || $bld_only );

    die "ERROR: --tiers 'all' is not permitted in 'stm remove'; specify explicit tier names.\n"
      if grep { lc($_) eq 'all' } @tiers;

    my $schema
      = ( @tiers || $orphans || $from_cfg )
      ? $self->_load_schema_required
      : $self->_load_schema_optional;

    my $cat_path = File::Spec->catfile( $self->base_dir, '.installed_catalog.json' );
    my $cat      = AI::SaveTheModels::Catalog::Installed->new( catalog_path => $cat_path )->load;

    my ( @items, @not_found, @external_notices, @warnings );
    my (%seen_path,     %whole_model_ids, %partial_model_ids,
        %cfg_model_ids, %cfg_engine_ids,  %arch_manifest_eids
    );

    my $add_item = sub (%it) {
        my $ck = File::Spec->canonpath( $it{path} );
        return if $seen_path{$ck}++;
        push @items, \%it;
    };

    # Resolve target model IDs when --models or --tiers are provided
    my @target_model_ids;
    if (@models) {
        my %seen_m;
        for my $id (@models) {
            safe_name( $id, 'model id' );
            push @target_model_ids, $id unless $seen_m{$id}++;
        }
    }
    elsif (@tiers) {
        my $sel = $schema->select_models( tiers => \@tiers );
        @target_model_ids = map { $_->id } @$sel;
        if ( !@target_model_ids ) {
            push @not_found, 'No configured models matched --tiers ' . join( ',', @tiers );
        }
    }

    # 1. Scoped or global --parts
    if ($parts) {
        my @scan_roots;
        if (@target_model_ids) {
            for my $id (@target_model_ids) {
                my $m_dir = File::Spec->catdir( $self->models_dir, $id );
                if ( -d $m_dir ) {
                    _assert_strictly_inside( $self->models_dir, $m_dir, 'model directory' );
                    push @scan_roots, [ $id, $m_dir ];
                }
            }
        }
        elsif ( -d $self->models_dir ) {
            push @scan_roots, [ '', $self->models_dir ];
        }

        for my $sr (@scan_roots) {
            my ( $mid, $rdir ) = @$sr;
            find(
                {   no_chdir => 1,
                    wanted   => sub {
                        my $p = $File::Find::name;
                        return if $p eq $rdir;
                        if ( -l $p ) {
                            $File::Find::prune = 1;
                            return;
                        }
                        my $bn = basename($p);
                        if ( $bn =~ /\A\./ && -d $p ) {
                            $File::Find::prune = 1;
                            return;
                        }
                        return unless -f $p && $bn =~ /\.part\z/i;
                        _assert_strictly_inside( $self->models_dir, $p, '.part file' );
                        $add_item->(
                            kind     => 'part_file',
                            root     => 'models_dir',
                            model_id => $mid,
                            path     => $p,
                            bytes    => ( -s $p // 0 ) + 0,
                            files    => 1,
                        );
                    },
                },
                $rdir
            );
        }
    }

    # 2. Model removals (whole directory OR --quant / --keep-default-quant)
    if ( @target_model_ids && !$parts ) {
        my $is_quant_mode = ( ( defined $quant && length $quant ) || $keep_def ) ? 1 : 0;

        for my $id (@target_model_ids) {
            my $m_dir = File::Spec->catdir( $self->models_dir, $id );
            my $mspec = defined($schema) ? $schema->model_by_id($id) : undef;
            my $cent  = $cat->{$id};

            if ( -l $m_dir ) {
                die "ERROR: Refusing to remove symlinked model directory '$m_dir'.\n";
            }

            if ($is_quant_mode) {
                if ( !-d $m_dir ) {
                    push @not_found, "Model '$id' is not installed on disk ('$m_dir')";
                    next;
                }
                _assert_strictly_inside( $self->models_dir, $m_dir, 'model directory' );
                my $ggufs = _list_primary_ggufs( $m_dir, $mspec, $cent );
                if ( !@$ggufs ) {
                    push @not_found, "No primary GGUF files found for model '$id'";
                    next;
                }

                my @to_delete;
                if ( defined $quant && length $quant ) {
                    my %matched_bases;
                    for my $g (@$ggufs) {
                        if ( basename($g) =~ /\Q$quant\E/i || $g =~ /\Q$quant\E/i ) {
                            $matched_bases{ _shard_base($g) } = 1;
                        }
                    }
                    @to_delete = grep { $matched_bases{ _shard_base($_) } } @$ggufs;
                    if ( !@to_delete ) {
                        push @not_found, "No GGUF matching '$quant' in model '$id'";
                        next;
                    }
                }
                else {
                    # --keep-default-quant: preserve all shards belonging to default quant
                    my %keep_bases;
                    if ( ref($cent) eq 'HASH' && defined $cent->{default} && -f $cent->{default} ) {
                        $keep_bases{ _shard_base( $cent->{default} ) } = 1;
                    }
                    if (   !%keep_bases
                        && defined $mspec
                        && defined $mspec->default_quant
                        && length $mspec->default_quant )
                    {
                        my $def_qr = compile_regex( 'default_quant', $mspec->default_quant );
                        for my $g (@$ggufs) {
                            $keep_bases{ _shard_base($g) } = 1 if defined $def_qr && $g =~ $def_qr;
                        }
                    }
                    if ( !%keep_bases ) {
                        $keep_bases{ _shard_base( $ggufs->[0] ) } = 1;
                    }
                    @to_delete = grep { !$keep_bases{ _shard_base($_) } } @$ggufs;
                    if ( !@to_delete ) {
                        push @not_found, "No non-default GGUF quantizations to remove in '$id'";
                        next;
                    }
                }

                if ( scalar(@to_delete) == scalar(@$ggufs) ) {
                    push @warnings,
                      "All GGUF quantizations in '$id' matched for removal; '$id' will be pruned from installed catalog.";
                }

                $partial_model_ids{$id} = 1;
                for my $g (@to_delete) {
                    _assert_strictly_inside( $self->models_dir, $g, 'quantization file' );
                    $add_item->(
                        kind     => 'quant_file',
                        root     => 'models_dir',
                        model_id => $id,
                        path     => $g,
                        bytes    => ( file_size_nosymlink($g) // 0 ) + 0,
                        files    => 1,
                    );
                }
            }
            else {
                # Whole model directory removal
                $whole_model_ids{$id} = 1;
                $cfg_model_ids{$id}   = 1 if $from_cfg;

                if ( -d $m_dir ) {
                    _assert_strictly_inside( $self->models_dir, $m_dir, 'model directory' );
                    my ( $bytes, $fcount ) = _measure_tree($m_dir);
                    $add_item->(
                        kind     => 'model_dir',
                        root     => 'models_dir',
                        model_id => $id,
                        path     => $m_dir,
                        bytes    => $bytes,
                        files    => $fcount,
                    );
                }
                else {
                    push @not_found, "Model '$id' not present on disk ('$m_dir')";
                }
            }
        }

        if ( $is_quant_mode && %partial_model_ids ) {
            push @warnings,
              "Tip: Update 'exclude_regex' or 'quant_regex' in ai_config.yaml so future 'stm pull' runs do not re-download removed quantizations.";
        }
    }

    # 3. Unconfigured orphan model directories (--orphans)
    if ($orphans) {
        my @cfg_models = @{ $schema->models };
        die "ERROR: Refusing --orphans against empty configuration '"
          . $self->config_file
          . "' (0 models defined).\n"
          unless @cfg_models;

        my %configured = map { $_->id => 1 } @cfg_models;
        if ( -d $self->models_dir ) {
            opendir( my $dh, $self->models_dir )
              or die "ERROR: Cannot read models directory '" . $self->models_dir . "': $!\n";
            my @entries = sort readdir($dh);
            closedir($dh);

            for my $name (@entries) {
                next if $name eq '.' || $name eq '..' || $name =~ /\A\./;
                my $full = File::Spec->catdir( $self->models_dir, $name );
                if ( -l $full ) {
                    push @warnings, "Skipping symlink entry in models_dir: '$full'";
                    next;
                }
                next unless -d $full;
                next if $configured{$name};

                _assert_strictly_inside( $self->models_dir, $full, 'orphan model directory' );
                $whole_model_ids{$name} = 1;
                my ( $bytes, $fcount ) = _measure_tree($full);
                $add_item->(
                    kind     => 'orphan_dir',
                    root     => 'models_dir',
                    model_id => $name,
                    path     => $full,
                    bytes    => $bytes,
                    files    => $fcount,
                );
            }
        }
    }

    # 4. Engine / Python venv / build-only / archive removals (--engines)
    if (@engines) {
        my %want_eng          = map { $_ => 1 } @engines;
        my $archive_dir       = File::Spec->catdir( $self->base_dir, 'archives' );
        my $eng_manifest_file = File::Spec->catfile( $archive_dir, 'engines_manifest.json' );
        my $eng_manifest      = {};
        if ( -f $eng_manifest_file && !-l $eng_manifest_file ) {
            my $dec = eval { decode_json( path($eng_manifest_file)->slurp_raw ) };
            $eng_manifest = $dec if !$@ && ref($dec) eq 'HASH';
        }

        for my $eid (@engines) {
            die "ERROR: Unsafe or reserved engine ID '" . sanitize_print($eid) . "'.\n"
              unless SafeEngineId->check($eid);

            my $espec = defined($schema) ? $schema->engine_by_id($eid) : undef;
            my $builder
              = defined($espec)
              ? $espec->builder
              : ( $eid eq 'python-default' ? 'python_venv' : 'cmake' );

            if ( $builder eq 'alien' ) {
                my $amod
                  = ( defined($espec) && $espec->alien_module ) ? $espec->alien_module : 'Alien::*';
                push @external_notices,
                  "Engine '$eid' is managed by CPAN Alien module '$amod' (not deleted; uninstall via: cpanm -U $amod).";
                $cfg_engine_ids{$eid} = 1 if $from_cfg;
                next;
            }
            if ( $builder eq 'system_tool' ) {
                my $bin = ( defined($espec) && $espec->binary ) ? $espec->binary : $eid;
                push @external_notices,
                  "Engine '$eid' references system PATH tool '$bin' (not deleted; uninstall via your OS package manager).";
                $cfg_engine_ids{$eid} = 1 if $from_cfg;
                next;
            }

            if ( $builder eq 'python_venv' ) {
                die "ERROR: --build-only is not supported for Python venv engine '$eid'.\n"
                  if $bld_only;

                my $vname = defined($espec) ? $espec->venv_name : 'venv';
                die "ERROR: Unsafe or reserved venv_name '$vname'.\n"
                  unless SafeEngineId->check($vname);

                # Check shared venv_name across surviving configured engines
                if ( defined $schema ) {
                    for my $other ( @{ $schema->python_engines } ) {
                        next if $want_eng{ $other->id };
                        if ( $other->venv_name eq $vname ) {
                            die "ERROR: Python venv '$vname' is shared with configured engine '"
                              . $other->id
                              . "'; specify both engines to remove it.\n";
                        }
                    }
                }

                my $vdir = File::Spec->catdir( $self->base_dir, $vname );
                die "ERROR: Refusing to remove symlinked venv directory '$vdir'.\n" if -l $vdir;
                $self->_assert_engine_disjoint( $vdir, $eid );
                $cfg_engine_ids{$eid} = 1 if $from_cfg;

                if ( -d $vdir ) {
                    _assert_strictly_inside( $self->base_dir, $vdir, 'python venv directory' );
                    my ( $bytes, $fcount ) = _measure_tree($vdir);
                    $add_item->(
                        kind      => 'venv_dir',
                        root      => 'base_dir',
                        engine_id => $eid,
                        path      => $vdir,
                        bytes     => $bytes,
                        files     => $fcount,
                    );
                }
                else {
                    push @not_found, "Python venv for '$eid' not present on disk ('$vdir')";
                }
                next;
            }

            # Native / compiled / release_binary engine
            my $eng_dir = File::Spec->catdir( $self->base_dir, $eid );
            die "ERROR: Refusing to remove symlinked engine directory '$eng_dir'.\n" if -l $eng_dir;
            $self->_assert_engine_disjoint( $eng_dir, $eid );

            if ($bld_only) {
                die "ERROR: --build-only is not supported for release_binary engine '$eid'.\n"
                  if $builder eq 'release_binary';

                my $btarget;
                if ( $builder eq 'cmake' ) {
                    $btarget = File::Spec->catdir( $eng_dir, 'build' );
                }
                elsif ( $builder eq 'cargo' ) {
                    $btarget = File::Spec->catdir( $eng_dir, 'target' );
                }
                elsif ( $builder eq 'make' ) {
                    $btarget = File::Spec->catfile( $eng_dir, '.build_ok' );
                    push @warnings,
                      "Engine '$eid' uses in-place 'make'; removing '.build_ok' stamp only (use full '--engines $eid' without --build-only for a clean tree).";
                }
                else {
                    die "ERROR: --build-only is not supported for builder '$builder' on '$eid'.\n";
                }

                if ( -l $btarget ) {
                    die "ERROR: Refusing to remove symlinked build path '$btarget'.\n";
                }
                if ( -e $btarget ) {
                    _assert_strictly_inside( $self->base_dir, $btarget, 'engine build directory' );
                    my ( $bytes, $fcount ) = _measure_tree($btarget);
                    $add_item->(
                        kind      => 'engine_build',
                        root      => 'base_dir',
                        engine_id => $eid,
                        path      => $btarget,
                        bytes     => $bytes,
                        files     => $fcount,
                    );
                }
                else {
                    push @not_found, "Build artifacts for engine '$eid' not present ('$btarget')";
                }
            }
            else {
                $cfg_engine_ids{$eid} = 1 if $from_cfg;
                if ( -d $eng_dir ) {
                    _assert_strictly_inside( $self->base_dir, $eng_dir, 'engine directory' );
                    my ( $bytes, $fcount ) = _measure_tree($eng_dir);
                    $add_item->(
                        kind      => 'engine_dir',
                        root      => 'base_dir',
                        engine_id => $eid,
                        path      => $eng_dir,
                        bytes     => $bytes,
                        files     => $fcount,
                    );
                }
                else {
                    push @not_found, "Engine '$eid' not present on disk ('$eng_dir')";
                }

                if ( $inc_arch && -d $archive_dir && !-l $archive_dir ) {
                    $arch_manifest_eids{$eid} = 1 if exists $eng_manifest->{$eid};
                    my @arch_candidates;
                    if ( ref( $eng_manifest->{$eid} ) eq 'HASH'
                        && defined $eng_manifest->{$eid}{file} )
                    {
                        push @arch_candidates,
                          File::Spec->catfile( $archive_dir,
                            basename( $eng_manifest->{$eid}{file} ) );
                    }
                    if ( opendir( my $adh, $archive_dir ) ) {
                        for my $af ( sort readdir($adh) ) {
                            next if $af eq 'engines_manifest.json' || $af =~ /\A\./;
                            if ( index( $af, "$eid-" ) == 0 ) {
                                push @arch_candidates, File::Spec->catfile( $archive_dir, $af );
                            }
                        }
                        closedir($adh);
                    }
                    for my $ap (@arch_candidates) {
                        next unless -f $ap && !-l $ap;
                        _assert_strictly_inside( $archive_dir, $ap, 'engine archive' );
                        $add_item->(
                            kind      => 'engine_archive',
                            root      => 'base_dir',
                            engine_id => $eid,
                            path      => $ap,
                            bytes     => ( -s $ap // 0 ) + 0,
                            files     => 1,
                        );
                    }
                }
                elsif ( !$inc_arch && ref( $eng_manifest->{$eid} ) eq 'HASH' ) {
                    push @warnings,
                      "Preserving offline archive for '$eid' in '$archive_dir' (pass --include-archives to delete).";
                }
            }
        }
    }

    my ( $total_bytes, $total_files ) = ( 0, 0 );
    for my $it (@items) {
        $total_bytes += $it->{bytes} // 0;
        $total_files += $it->{files} // 0;
    }

    return {
        items                       => \@items,
        total_bytes                 => $total_bytes,
        total_files                 => $total_files,
        whole_model_ids             => [ sort keys %whole_model_ids ],
        partial_model_ids           => [ sort keys %partial_model_ids ],
        from_config                 => $from_cfg,
        config_model_ids            => [ sort keys %cfg_model_ids ],
        config_engine_ids           => [ sort keys %cfg_engine_ids ],
        archive_manifest_engine_ids => [ sort keys %arch_manifest_eids ],
        include_archives            => $inc_arch,
        not_found                   => \@not_found,
        external_notices            => \@external_notices,
        warnings                    => \@warnings,
    };
}

#-----------------------------------------------------------------------------
# Purpose : Recursively delete a directory tree in a single pass, calling
#           lstat immediately before every decision and verifying (dev, ino)
#           stability on POSIX prior to rmdir.
# Args    : $dir       - Target file, symlink, or directory path.
#           $freed_ref - ScalarRef accumulating unlinked regular-file bytes.
#           $count_ref - ScalarRef accumulating unlinked file/symlink counts.
#           $errs_ref  - ArrayRef collecting { path, error } failures.
# Returns : Nothing (updates accumulator references in place).
# Throws  : None (filesystem errors are recorded in $errs_ref).
#-----------------------------------------------------------------------------
sub _delete_dir_anchored ( $dir, $freed_ref, $count_ref, $errs_ref ) {
    # Security invariant (SEC-10): Single-pass lstat-before-action recursive deletion
    # with pre/post (dev, ino) verification to eliminate two-pass chmod/unlink symlink TOCTOU.
    my @lst = lstat($dir);
    if ( !@lst ) {
        push @$errs_ref, { path => $dir, error => "$!" } if $! != ENOENT;
        return;
    }

    if ( -l _ ) {
        # Symlink inside tree: unlink the link itself, never recurse or chmod!
        if ( unlink($dir) || $! == ENOENT ) {
            $$count_ref += 1;
        }
        else {
            push @$errs_ref, { path => $dir, error => "$!" };
        }
        return;
    }

    if ( !-d _ ) {
        my $sz = ( -s _ // 0 ) + 0;
        chmod oct('0600'), $dir if !is_win() && !-w _;    # Handle read-only .git packfiles
        if ( unlink($dir) || $! == ENOENT ) {
            $$freed_ref += $sz;
            $$count_ref += 1;
        }
        else {
            push @$errs_ref, { path => $dir, error => "$!" };
        }
        return;
    }

    # DEFENSIVE: Ensure directory is writable before reading/unlinking children
    # (for example read-only .git object directories).
    chmod oct('0700'), $dir if !-w _;
    opendir( my $dh, $dir ) or do {
        push @$errs_ref, { path => $dir, error => "$!" } if $! != ENOENT;
        return;
    };
    my @children = grep { $_ ne '.' && $_ ne '..' } readdir($dh);
    closedir($dh);

    for my $name (@children) {
        my $child = File::Spec->catfile( $dir, $name );
        _delete_dir_anchored( $child, $freed_ref, $count_ref, $errs_ref );
    }

    # Confirm the directory identity did not change (symlink/rename swap) before rmdir.
    my @post = lstat($dir);
    if ( @post && !-l _ && -d _ && ( is_win() || ( $post[0] == $lst[0] && $post[1] == $lst[1] ) ) )
    {
        if ( !rmdir($dir) && $! != ENOENT ) {
            push @$errs_ref, { path => $dir, error => "$!" };
        }
    }
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Entry point for safe bottom-up deletion of a non-symlink target.
# Args    : $target - Top-level file or directory path to remove.
# Returns : List ($freed_bytes, $deleted_files, $errors_aref).
# Throws  : None (refusals and errors are returned in $errors_aref).
#-----------------------------------------------------------------------------
sub _delete_tree_bottom_up ($target) {
    my @errors;
    my $deleted_files = 0;
    my $freed_bytes   = 0;

    if ( -l $target ) {
        push @errors, { path => $target, error => 'Refusing to delete top-level symlink target' };
        return ( $freed_bytes, $deleted_files, \@errors );
    }

    if ( !-e $target ) {
        return ( 0, 0, [] );
    }

    _delete_dir_anchored( $target, \$freed_bytes, \$deleted_files, \@errors );
    return ( $freed_bytes, $deleted_files, \@errors );
}

#-----------------------------------------------------------------------------
# Purpose : Phase 2 executor: acquire canonical locks, unlink disk targets
#           first (ENOSPC-safe), synchronize JSON/manifest/YAML metadata, and
#           emit stale-artifact warnings.
# Args    : $self - AI::SaveTheModels::Remover instance.
#           $plan - Plan HashRef returned by $self->plan(...).
# Returns : Execution summary HashRef { ok, exit_code, interrupted,
#           [signal,] freed_bytes, deleted_files, deleted_items, errors,
#           config_removed, warnings }.
# Throws  : Dies on lock acquisition failure or YAML excision invariant failure.
#-----------------------------------------------------------------------------
sub execute ( $self, $plan ) {
    my @items     = @{ $plan->{items}                       // [] };
    my @whole_m   = @{ $plan->{whole_model_ids}             // [] };
    my @partial_m = @{ $plan->{partial_model_ids}           // [] };
    my @cfg_m     = @{ $plan->{config_model_ids}            // [] };
    my @cfg_e     = @{ $plan->{config_engine_ids}           // [] };
    my @arch_e    = @{ $plan->{archive_manifest_engine_ids} // [] };
    my $from_cfg  = $plan->{from_config} ? 1 : 0;

    my $ledger_path = File::Spec->catfile( $self->models_dir, '.verified_hashes.json' );
    my $cat_path    = File::Spec->catfile( $self->base_dir,   '.installed_catalog.json' );
    my $eng_manifest_path
      = File::Spec->catfile( $self->base_dir, 'archives', 'engines_manifest.json' );
    my $has_disk_ops   = ( @items > 0 )                                                 ? 1 : 0;
    my $has_cat_clean  = ( ( @whole_m || @partial_m ) && -f $cat_path )                 ? 1 : 0;
    my $has_led_clean  = ( ( @whole_m || @partial_m ) && -f $ledger_path )              ? 1 : 0;
    my $has_arch_clean = ( @arch_e && -f $eng_manifest_path )                           ? 1 : 0;
    my $has_cfg_ops    = ( $from_cfg && ( @cfg_m || @cfg_e ) && -f $self->config_file ) ? 1 : 0;

    # Pure idempotent no-op: do NOT create directories or lockfiles!
    if ( !$has_disk_ops && !$has_cat_clean && !$has_led_clean && !$has_arch_clean && !$has_cfg_ops )
    {
        return {
            ok             => 1,
            exit_code      => 0,
            interrupted    => 0,
            freed_bytes    => 0,
            deleted_files  => 0,
            deleted_items  => [],
            errors         => [],
            config_removed => { changed => 0, removed_models => [], removed_engines => [] },
            warnings       => [ @{ $plan->{warnings} // [] } ],
        };
    }

    my @locks;
    my $touches_models = ( grep { ( $_->{root} // '' ) eq 'models_dir' } @items ) || $has_led_clean;
    my $touches_base
      = ( grep { ( $_->{root} // '' ) eq 'base_dir' } @items )
      || $has_cat_clean
      || $has_arch_clean
      || ( ( @whole_m || @partial_m ) && -d $self->base_dir );

    push @locks, File::Spec->catfile( $self->models_dir, '.stm.lock' )
      if $touches_models && -d $self->models_dir;
    push @locks, File::Spec->catfile( $self->base_dir, '.stm.base.lock' )
      if $touches_base && -d $self->base_dir;

    return with_locks(
        \@locks,
        sub {
            my $stop_sig = '';
            # Security invariant (SEC-17): Localize $! and $^E inside %SIG handlers.
            local $SIG{INT}   = sub { local ( $!, $^E ); $stop_sig ||= 'INT'; };
            local $SIG{TERM}  = sub { local ( $!, $^E ); $stop_sig ||= 'TERM'; };
            local $SIG{HUP}   = sub { local ( $!, $^E ); $stop_sig ||= 'HUP'; };
            local $SIG{BREAK} = sub { local ( $!, $^E ); $stop_sig ||= 'BREAK'; }
              if exists $SIG{BREAK};

            my $freed_bytes   = 0;
            my $deleted_files = 0;
            my ( @deleted_items,     @errors );
            my ( %failed_models,     %failed_engines, %deleted_archive_engines );
            my ( @pruned_file_paths, @pruned_dir_prefixes );

            # Step 1: Delete disk targets FIRST (ENOSPC-safe: frees space before writing JSON/YAML)
            for my $it (@items) {
                last if length $stop_sig;
                my $target = $it->{path};
                my $root
                  = ( $it->{root} // '' ) eq 'models_dir' ? $self->models_dir : $self->base_dir;

                # Re-validate TOCTOU containment & non-symlink right before unlinking
                my $valid = eval {
                    if ( ( $it->{kind} // '' ) eq 'engine_archive' ) {
                        my $arch_root = File::Spec->catdir( $self->base_dir, 'archives' );
                        _assert_strictly_inside( $arch_root, $target, $it->{kind} );
                        if ( defined $it->{engine_id} ) {
                            $self->_assert_engine_disjoint( $target, $it->{engine_id},
                                allow_archives => 1 );
                        }
                    }
                    else {
                        _assert_strictly_inside( $root, $target, $it->{kind} );
                        if ( defined $it->{engine_id} ) {
                            $self->_assert_engine_disjoint( $target, $it->{engine_id} );
                        }
                    }
                    1;
                };
                if ( !$valid ) {
                    my $e = $@ || 'containment check failed';
                    chomp $e;
                    push @errors, { path => $target, error => $e };
                    $failed_models{ $it->{model_id} } = 1
                      if defined $it->{model_id} && length $it->{model_id};
                    $failed_engines{ $it->{engine_id} } = 1
                      if defined $it->{engine_id} && length $it->{engine_id};
                    next;
                }

                my ( $b, $fc, $item_errs ) = _delete_tree_bottom_up($target);
                $freed_bytes   += $b;
                $deleted_files += $fc;

                if ( $it->{kind} =~ /_dir\z/ ) {
                    push @pruned_dir_prefixes, $target;
                }
                else {
                    push @pruned_file_paths, $target;
                }

                if (@$item_errs) {
                    push @errors, @$item_errs;
                    $failed_models{ $it->{model_id} } = 1
                      if defined $it->{model_id} && length $it->{model_id};
                    $failed_engines{ $it->{engine_id} } = 1
                      if defined $it->{engine_id} && length $it->{engine_id};
                }
                else {
                    push @deleted_items, $it;
                    if ( $it->{kind} eq 'engine_archive' && defined $it->{engine_id} ) {
                        $deleted_archive_engines{ $it->{engine_id} } = 1;
                    }
                }
            }

   # If interrupted before finishing, mark not-yet-processed targets as incomplete for --from-config
            if ( length $stop_sig ) {
                my %done_paths = map { $_->{path} => 1 } @deleted_items;
                for my $it (@items) {
                    next if $done_paths{ $it->{path} };
                    $failed_models{ $it->{model_id} } = 1
                      if defined $it->{model_id} && length $it->{model_id};
                    $failed_engines{ $it->{engine_id} } = 1
                      if defined $it->{engine_id} && length $it->{engine_id};
                }
            }

            # Step 2: Reload and flush .verified_hashes.json inside lock
            if ( -f $ledger_path && !-l $ledger_path ) {
                my $ledger
                  = AI::SaveTheModels::Integrity::Ledger->new( ledger_path => $ledger_path );
                $ledger->reload;
                $ledger->prune_paths( \@pruned_file_paths ) if @pruned_file_paths;
                for my $pfx (@pruned_dir_prefixes) {
                    $ledger->prune_prefix($pfx);
                }
                for my $mid (@whole_m) {
                    $ledger->prune_prefix( File::Spec->catdir( $self->models_dir, $mid ) );
                }
                $ledger->prune_missing;
                $ledger->flush;
            }

            # Step 3: Reload and repair/prune .installed_catalog.json inside lock
            if ( -f $cat_path && !-l $cat_path ) {
                my $inst  = AI::SaveTheModels::Catalog::Installed->new( catalog_path => $cat_path );
                my $cdata = $inst->load;
                my $dirty = 0;

                for my $mid (@whole_m) {
                    next if $failed_models{$mid};
                    if ( exists $cdata->{$mid} ) {
                        delete $cdata->{$mid};
                        $dirty = 1;
                    }
                }

               # Repair default GGUF or prune entry for partial (--quant) or partially failed models
                for my $mid ( @partial_m, keys %failed_models ) {
                    next unless exists $cdata->{$mid};
                    my $entry = $cdata->{$mid};
                    my $def   = $entry->{default} // '';
                    if ( length($def) && !-e $def ) {
                        my $m_dir  = $entry->{dir} || File::Spec->catdir( $self->models_dir, $mid );
                        my $remain = _list_primary_ggufs( $m_dir, undef, $entry );
                        if (@$remain) {
                            $entry->{default} = $remain->[0];
                        }
                        else {
                            delete $cdata->{$mid};
                        }
                        $dirty = 1;
                    }
                }

                $inst->save($cdata) if $dirty;
            }

# Step 4: Prune engines_manifest.json if --include-archives deleted tarballs or targeted stale entries
            for my $eid (@arch_e) {
                $deleted_archive_engines{$eid} = 1 unless $failed_engines{$eid};
            }
            if (%deleted_archive_engines) {
                my $mf
                  = File::Spec->catfile( $self->base_dir, 'archives', 'engines_manifest.json' );
                if ( -f $mf && !-l $mf ) {
                    my $mdata = eval { decode_json( path($mf)->slurp_raw ) };
                    if ( !$@ && ref($mdata) eq 'HASH' ) {
                        my $mdirty = 0;
                        for my $eid ( keys %deleted_archive_engines ) {
                            next if $failed_engines{$eid};
                            if ( exists $mdata->{$eid} ) {
                                delete $mdata->{$eid};
                                $mdirty = 1;
                            }
                        }
                        atomic_write_raw( $mf, encode_json($mdata) ) if $mdirty;
                    }
                }
            }

          # Step 5: Comment-preserving --from-config excision (ONLY for targets without disk errors)
            my $cfg_res = { changed => 0, removed_models => [], removed_engines => [] };
            if ( $has_cfg_ops && !length($stop_sig) ) {
                my @ok_m = grep { !$failed_models{$_} } @cfg_m;
                my @ok_e = grep { !$failed_engines{$_} } @cfg_e;
                if ( @ok_m || @ok_e ) {
                    $cfg_res = AI::SaveTheModels::Config::Loader->remove_entries(
                        $self->config_file,
                        model_ids  => \@ok_m,
                        engine_ids => \@ok_e,
                    );
                }
            }

            # Step 6: Non-mutating post-removal stale artifact warnings
            my @warnings = @{ $plan->{warnings} // [] };
            if ( @deleted_items > 0 ) {
                my $launcher = File::Spec->catfile( $self->base_dir, 'run_model.pl' );
                if ( -f $launcher ) {
                    push @warnings,
                      "Standalone launcher '$launcher' exists; run 'stm export-launcher' to refresh it.";
                }
                my $manifest = File::Spec->catfile( $self->models_dir, 'manifest.json' );
                if ( -f $manifest ) {
                    push @warnings,
                      "Offline manifest '$manifest' is now stale; re-run 'stm manifest export' to update it.";
                }
            }

            if ( length $stop_sig ) {
                return {
                    ok             => 0,
                    exit_code      => ( $stop_sig eq 'INT' ? 130 : 143 ),
                    interrupted    => 1,
                    signal         => $stop_sig,
                    freed_bytes    => $freed_bytes,
                    deleted_files  => $deleted_files,
                    deleted_items  => \@deleted_items,
                    errors         => \@errors,
                    config_removed => $cfg_res,
                    warnings       => \@warnings,
                };
            }

            return {
                ok             => ( @errors == 0 ) ? 1 : 0,
                exit_code      => ( @errors == 0 ) ? 0 : 1,
                interrupted    => 0,
                freed_bytes    => $freed_bytes,
                deleted_files  => $deleted_files,
                deleted_items  => \@deleted_items,
                errors         => \@errors,
                config_removed => $cfg_res,
                warnings       => \@warnings,
            };
        }
    );
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Remover - Two-phase safe planner and executor for model and engine removal

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Remover> distributed as part
of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Remover;

    my $rm = AI::SaveTheModels::Remover->new(
        base_dir    => "$ENV{HOME}/local-ai",
        models_dir  => '/mnt/storage/ai-models',
        config_file => 'ai_config.yaml',
    );

    # Phase 1: Inspect targets without touching disk or acquiring locks
    my $plan = $rm->plan(
        models             => ['qwen3-14b'],
        keep_default_quant => 1,
    );

    # Phase 2: Execute deletions under canonical locks (ENOSPC-safe order)
    my $res = $rm->execute($plan);
    die "Removal incomplete\n" unless $res->{ok};

=head1 DESCRIPTION

C<AI::SaveTheModels::Remover> implements safe two-phase planning and execution
for reclaiming disk space across:

=over 4

=item *

Whole model directories (C<--models>, C<--tiers>) and unconfigured orphan
directories (C<--orphans>, refusing to run against an empty 0-model config).

=item *

Individual GGUF quantizations (C<--quant>) or all non-default quantizations
(C<--keep-default-quant>), keeping sharded sets intact and protecting
auxiliary weights (C<mmproj>, C<ae.safetensors>, C<clip_l.safetensors>, and
C<t5xxl*.gguf>).

=item *

Incomplete C<*.part> staging files (C<--parts>).

=item *

Managed engines, compiled build directories (C<--build-only>), Python virtual
environments (refusing to delete a C<venv_name> shared with surviving engines),
and optional offline source/release tarballs (C<--include-archives>). External
C<alien> and C<system_tool> engines are never deleted; uninstall notices are
returned instead.

=back

Disk files are unlinked before C<.verified_hashes.json>,
C<.installed_catalog.json>, C<engines_manifest.json>, and (with
C<from_config =E<gt> 1>) C<ai_config.yaml> are updated so cleanup succeeds
even on 100%-full (C<ENOSPC>) volumes.

=head1 ATTRIBUTES

=over 4

=item C<base_dir>

Required root installation directory containing engines, Python virtual
environments, C<archives/>, and C<.installed_catalog.json>.

=item C<models_dir>

Required directory containing downloaded model weights,
C<.verified_hashes.json>, and C<.stm.lock>.

=item C<config_file>

Path to C<ai_config.yaml>. Defaults to C<'ai_config.yaml'>.

=item C<schema>

Optional preloaded L<AI::SaveTheModels::Config::Schema> instance. Loaded on
demand when omitted (required for C<tiers>, C<orphans>, and C<from_config>).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $rm->plan( %opts ) >>

Read-only planner accepting C<models>, C<tiers>, C<engines>, C<quant>,
C<keep_default_quant>, C<parts>, C<orphans>, C<build_only>,
C<include_archives>, and C<from_config>. Returns a plan hashref containing
C<items>, C<total_bytes>, C<total_files>, C<whole_model_ids>,
C<partial_model_ids>, C<from_config>, C<config_model_ids>,
C<config_engine_ids>, C<archive_manifest_engine_ids>, C<include_archives>,
C<not_found>, C<external_notices>, and C<warnings>.

=item C<< $rm->execute( $plan ) >>

Executes a plan hashref returned by C<plan()>. Returns immediately as a pure
no-op (creating no directories or lockfiles) when no disk or metadata changes
are pending. Otherwise acquires canonical locks, deletes targets first,
synchronizes state files, excises successful C<from_config> entries from
C<ai_config.yaml>, and emits stale-artifact warnings if C<run_model.pl> or
C<manifest.json> exists. Returns a hashref with C<ok>, C<exit_code>,
C<interrupted> (plus C<signal> when interrupted), C<freed_bytes>,
C<deleted_files>, C<deleted_items>, C<errors>, C<config_removed>, and
C<warnings>.

=back

=head1 CONCURRENCY, LOCKING & CRASH SAFETY

Mutating executions acquire sorted non-blocking advisory locks via
L<AI::SaveTheModels::Platform/with_locks> on C<.stm.lock> and/or
C<.stm.base.lock>. Signal handlers for C<INT>, C<TERM>, C<HUP>, and C<BREAK>
(where available) localize C<$!> and C<$^E>, stop between targets, and mark
unprocessed entries as failed so C<--from-config> never removes entries whose
disk cleanup did not finish. Exit codes are C<0> (ok), C<1> (errors), C<130>
(C<INT>), and C<143> (other signals).

=head1 SECURITY INVARIANTS

=over 4

=item *

B<Single-pass anchored deletion (C<SEC-10>):> C<_delete_dir_anchored> calls
C<lstat> immediately before every unlink, chmod, or opendir decision, never
recurses into or calls C<chmod> on symlinks, and verifies pre/post
C<(dev, ino)> equality before POSIX C<rmdir>.

=item *

B<Signal-safe errno preservation (C<SEC-17>):> Every installed C<%SIG> handler
localizes C<($!, $^E)> so interrupted syscalls do not observe corrupted error
numbers.

=item *

B<Strict containment & disjointness:> Every deletion target is checked by
C<_assert_strictly_inside> (blocking root self-deletion, C<..> traversal, and
intermediate symlink hops) both during C<plan()> and again immediately before
unlinking in C<execute()>. Engine and venv targets must also be disjoint from
C<models_dir>, C<config_file>, and (unless C<include_archives =E<gt> 1>)
C<archives/>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Specify at least one target to remove ...>

Thrown by C<plan()> when none of C<models>, C<tiers>, C<engines>, C<parts>, or
C<orphans> are provided.

=item C<ERROR: --tiers 'all' is not permitted in 'stm remove'; specify explicit tier names.>

Thrown by C<plan()> to prevent accidental wholesale catalog deletion.

=item C<ERROR: Refusing --orphans against empty configuration ...>

Thrown by C<plan()> when C<ai_config.yaml> defines zero models.

=item C<ERROR: Refusing to delete root directory ... / escapes root ... / Refusing symlink component ...>

Thrown by C<_assert_strictly_inside> on containment or symlink violations.

=item C<ERROR: Refusing engine 'E<lt>idE<gt>' deletion: target ... overlaps protected ...>

Thrown by C<_assert_engine_disjoint> when an engine/venv path overlaps
C<models_dir>, C<config_file>, or C<archives/>.

=item C<ERROR: Python venv 'E<lt>nameE<gt>' is shared with configured engine ...>

Thrown by C<plan()> when removing one engine would break another surviving
Python engine sharing the same C<venv_name>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Reads C<config_file> (optional unless C<tiers>, C<orphans>, or C<from_config>
are requested) and updates C<.verified_hashes.json>,
C<.installed_catalog.json>, C<archives/engines_manifest.json>, and (with
C<from_config>) C<ai_config.yaml>. Reads no environment variables directly.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Cwd>, L<Errno>, L<File::Basename>, L<File::Find>,
L<File::Spec>.

=item *

CPAN modules: L<JSON::MaybeXS>, L<Moo>, L<Path::Tiny>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Catalog::Installed>,
L<AI::SaveTheModels::Config::Loader>, L<AI::SaveTheModels::Integrity::Ledger>,
L<AI::SaveTheModels::Platform>, L<AI::SaveTheModels::Security>,
L<AI::SaveTheModels::Types>.

=back

=head1 INCOMPATIBILITIES

On Windows, POSIX C<(dev, ino)> identity checks prior to C<rmdir> are skipped
because Win32 C<lstat> does not expose stable inode numbers; symlink and
containment checks remain active.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

C<--build-only> is not supported for C<python_venv> or C<release_binary>
engines, and for in-place C<make> engines it removes only the C<.build_ok>
stamp.

=item *

External C<alien> and C<system_tool> engines are not uninstalled directly;
guidance notices are emitted in C<external_notices>.

=back

=head1 SEE ALSO

L<AI::SaveTheModels>, L<AI::SaveTheModels::Integrity::Ledger>,
L<AI::SaveTheModels::Catalog::Installed>, L<AI::SaveTheModels::Config::Loader>,
L<stm>.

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

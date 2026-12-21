package AI::SaveTheModels::Config::Loader;
# ABSTRACT: YAML::PP config loader with v1 compatibility and comment-preserving append/remove

use v5.36;

# VERSION

use Moo;
use JSON::MaybeXS ();
use Path::Tiny    qw(path);
use Scalar::Util  qw(refaddr);
use YAML::PP;

use AI::SaveTheModels::Config::EngineSpec;
use AI::SaveTheModels::Config::ModelSpec;
use AI::SaveTheModels::Config::Schema;
use AI::SaveTheModels::Platform qw(with_locks);
use AI::SaveTheModels::Security qw(
  assert_not_symlink
  atomic_write_raw
  sanitize_print
  sysopen_nosymlink_ro
  yaml_escape
);

# Security invariant (SEC-18): Bound config file size, YAML nesting depth, and expanded
# node count to prevent OOM DoS from oversized files or exponential alias DAGs.
my $MAX_CONFIG_BYTES = 16 * 1024 * 1024;
my $MAX_YAML_NODES   = 100_000;
my $MAX_YAML_DEPTH   = 64;

=for security
YAML parsing and disk reads enforce layered DoS and integrity defenses under
SEC-11 and SEC-18: `_slurp_config_file` rejects symlinks, opens the descriptor
with `O_NOFOLLOW` via `sysopen_nosymlink_ro`, checks `-s $fh`, and caps reads at
`$MAX_CONFIG_BYTES + 1` (16 MiB) so a file growing between `stat` and `read`
cannot bypass the limit. `load_string` and `remove_entries` configure `YAML::PP`
with `cyclic_refs => 'fatal'` and `duplicate_keys => 0`. `from_hashref` then
runs `_check_yaml_complexity` to enforce a maximum nesting depth of 64, an
expanded node budget of 100,000 (neutralizing exponential alias DAG "billion
laughs" payloads), and active-recursion-stack cycle detection.

=cut

=for architecture
Loader transparently accepts both v1 (`infra:` + `python:`) and v2 (`engines:`)
configurations, projecting them into unified Config::Schema, EngineSpec, and
ModelSpec objects. In-place mutation helpers (`append_models`, `remove_entries`)
serialize writers under `<config>.lock` via `with_locks`, preserve user
comments and line endings, refuse YAML anchors/aliases during excision, and
validate surviving entries via canonical-JSON semantic equivalence before
atomically replacing the file via `atomic_write_raw`.

=cut

my %DRIVER_BY_NAME = (
    'llama.cpp'            => 'LlamaCpp',
    'llamacpp'             => 'LlamaCpp',
    'whisper.cpp'          => 'WhisperCpp',
    'whispercpp'           => 'WhisperCpp',
    'stable-diffusion.cpp' => 'StableDiffusionCpp',
    'sd.cpp'               => 'StableDiffusionCpp',
    'strata'               => 'Strata',
    'python-default'       => 'PythonVenv',
);

my @MODEL_COMPARE_ATTRS = qw(
  id tier kind source engine repo rev model model_url filename sha256
  quant_regex exclude_regex default_quant mmproj flags
  vae_url vae_sha256 clip_l_url clip_l_sha256 t5xxl_url t5xxl_sha256
  files license
);

my @ENGINE_COMPARE_ATTRS = qw(
  id driver builder repo rev recursive cmake targets cargo_flags make_args
  release_url sha256 binary alien_module launch_template
  venv_name index_url torch_pkgs extra_pkgs use_uv archive_source env
);

#-----------------------------------------------------------------------------
# Purpose : Infer the engine driver class suffix from an engine name when no
#           explicit `driver` field is declared.
# Args    : $name     - Engine identifier or legacy `name` string.
#           $explicit - Optional explicit driver string (takes precedence).
# Returns : Str driver class suffix (default 'Generic').
# Throws  : None.
#-----------------------------------------------------------------------------
sub _infer_driver ( $name, $explicit = undef ) {
    return $explicit if defined $explicit && length $explicit;
    return $DRIVER_BY_NAME{ lc( $name // '' ) } // 'Generic';
}

#-----------------------------------------------------------------------------
# Purpose : Infer a model entry's `source` backend from legacy v1 `kind`/`repo`
#           fields when `source` is omitted.
# Args    : $raw - Raw parsed model entry HashRef.
# Returns : Str source backend identifier ('whisper', 'direct_url', or
#           'huggingface').
# Throws  : None.
#-----------------------------------------------------------------------------
sub _infer_source ($raw) {
    return $raw->{source} if defined $raw->{source} && length $raw->{source};
    my $kind = $raw->{kind} // '';
    return 'whisper'    if $kind eq 'whisper';
    return 'direct_url' if $kind eq 'direct_url';
    return 'direct_url' if $kind eq 'sd_single' && !$raw->{repo};
    return 'huggingface';
}

#-----------------------------------------------------------------------------
# Purpose : Recursively enforce maximum YAML nesting depth, expanded node
#           budget, and cycle freedom to defeat alias-expansion DAG bombs.
# Args    : $node       - Current scalar, HashRef, or ArrayRef node.
#           $depth      - Current nesting depth (default 0).
#           $budget_ref - ScalarRef tracking total visited expanded nodes.
#           $stack      - HashRef of active ancestor `refaddr` values.
# Returns : Nothing (undef).
# Throws  : Dies if depth > 64, expanded node count > 100,000, or a cycle is
#           encountered on the active recursion stack.
#-----------------------------------------------------------------------------
sub _check_yaml_complexity ( $node, $depth = 0, $budget_ref = undef, $stack = undef ) {
    my $budget = $budget_ref // \( my $cnt = 0 );    # Fresh counter at root call
    $stack //= {};

    die "ERROR: YAML configuration exceeds maximum nesting depth ($MAX_YAML_DEPTH).\n"
      if $depth > $MAX_YAML_DEPTH;
    die "ERROR: YAML configuration exceeds maximum expanded node budget ($MAX_YAML_NODES).\n"
      if ++$$budget > $MAX_YAML_NODES;

    my $r = ref($node);
    return unless $r;

    my $addr = refaddr($node);
    die "ERROR: Cyclic YAML reference detected in configuration.\n"
      if $stack->{$addr};

    # DEFENSIVE: Track only active recursion ancestors (not all visited nodes) so
    # harmless repeated YAML aliases remain allowed while still counting against
    # the expanded node budget and rejecting true reference cycles.
    $stack->{$addr} = 1;
    if ( $r eq 'HASH' ) {
        for my $k ( keys %$node ) {
            _check_yaml_complexity( $node->{$k}, $depth + 1, $budget, $stack );
        }
    }
    elsif ( $r eq 'ARRAY' ) {
        for my $el (@$node) {
            _check_yaml_complexity( $el, $depth + 1, $budget, $stack );
        }
    }
    delete $stack->{$addr};
    return;
}

#-----------------------------------------------------------------------------
# Purpose : Read a configuration file safely without following symlinks while
#           enforcing the 16 MiB size ceiling before and during the read.
# Args    : $file - Filesystem path to the YAML configuration file.
# Returns : Raw byte Str contents of `$file`.
# Throws  : Dies if `$file` is a symlink, missing, unreadable, or > 16 MiB.
#-----------------------------------------------------------------------------
sub _slurp_config_file ($file) {
    assert_not_symlink($file);
    die "ERROR: Cannot read '$file': file does not exist.\n"
      unless -e $file;
    # Security invariant (SEC-11, SEC-18): Open config atomically via O_NOFOLLOW and cap read size.
    my $fh = sysopen_nosymlink_ro($file);
    my $sz = -s $fh;
    if ( defined($sz) && $sz > $MAX_CONFIG_BYTES ) {
        close $fh;
        die "ERROR: Config file '$file' exceeds maximum allowed size ($MAX_CONFIG_BYTES bytes).\n";
    }
    my $raw_yaml = '';
    # DEFENSIVE: Read at most cap + 1 bytes so a concurrent writer appending after
    # `-s $fh` cannot trigger an unbounded slurp.
    my $n = read( $fh, $raw_yaml, $MAX_CONFIG_BYTES + 1 );
    close $fh;
    die "ERROR: Cannot read '$file': $!\n" unless defined $n;
    die "ERROR: Config file '$file' exceeds maximum allowed size ($MAX_CONFIG_BYTES bytes).\n"
      if length($raw_yaml) > $MAX_CONFIG_BYTES;
    return $raw_yaml;
}

#-----------------------------------------------------------------------------
# Purpose : Load and validate a v1 or v2 `ai_config.yaml` file from disk via
#           `O_NOFOLLOW` bounded read.
# Args    : $class - Package name.
#           $file  - Filesystem path to the YAML configuration file.
# Returns : Validated AI::SaveTheModels::Config::Schema instance.
# Throws  : Dies on empty path, symlink, missing file, > 16 MiB file, YAML
#           syntax/security error, or schema/type validation failure.
#-----------------------------------------------------------------------------
sub load_file ( $class, $file ) {
    die "ERROR: Config file path is required.\n"
      unless defined $file && length $file;
    my $raw_yaml = _slurp_config_file($file);
    return $class->load_string( $raw_yaml, source_file => "$file" );
}

#-----------------------------------------------------------------------------
# Purpose : Parse an in-memory YAML string with strict `YAML::PP` settings and
#           construct a validated Config::Schema object.
# Args    : $class     - Package name.
#           $yaml_text - Raw YAML text (must be <= 16 MiB).
#           %opts      - Optional named arguments:
#                        source_file => Str recorded on the returned Schema
# Returns : Validated AI::SaveTheModels::Config::Schema instance.
# Throws  : Dies on > 16 MiB input, YAML parse error, cyclic references,
#           duplicate keys, non-mapping root, or downstream schema errors.
#-----------------------------------------------------------------------------
sub load_string ( $class, $yaml_text, %opts ) {
    my $source_file = $opts{source_file} // '';
    die "ERROR: Config YAML exceeds maximum allowed size ($MAX_CONFIG_BYTES bytes).\n"
      if defined($yaml_text) && length($yaml_text) > $MAX_CONFIG_BYTES;

    # Security invariant (SEC-18): Explicitly enforce fatal cyclic_refs and disallow duplicate keys.
    my $ypp = YAML::PP->new(
        boolean        => 'perl',
        cyclic_refs    => 'fatal',
        duplicate_keys => 0,
    );
    my $cfg = eval { $ypp->load_string($yaml_text) };
    if ($@) {
        die "ERROR: Cannot parse YAML" . ( length($source_file) ? " '$source_file'" : '' ) . ": $@";
    }
    die "ERROR: Configuration root must be a YAML mapping.\n"
      unless ref($cfg) eq 'HASH';

    return $class->from_hashref( $cfg, source_file => $source_file );
}

#-----------------------------------------------------------------------------
# Purpose : Validate complexity and structural types of a decoded YAML HashRef
#           and normalize v1 (`infra:`, `python:`) and v2 (`engines:`) layouts
#           into a Config::Schema object.
# Args    : $class - Package name.
#           $cfg   - Decoded root HashRef.
#           %opts  - Optional named arguments:
#                    source_file => Str recorded on the returned Schema
# Returns : Validated AI::SaveTheModels::Config::Schema instance.
# Throws  : Dies on non-HashRef root, complexity/cycle violation, invalid
#           section container type, or EngineSpec/ModelSpec constraint error.
#-----------------------------------------------------------------------------
sub from_hashref ( $class, $cfg, %opts ) {
    # Phase 1: Enforce root mapping type, YAML complexity budget, and section shapes.
    die "ERROR: Configuration root must be a YAML mapping.\n"
      unless ref($cfg) eq 'HASH';

    _check_yaml_complexity($cfg);

    my $source_file = $opts{source_file} // '';

    for my $list_key (qw(infra engines models)) {
        die "ERROR: '$list_key' must be a YAML list.\n"
          if defined $cfg->{$list_key} && ref( $cfg->{$list_key} ) ne 'ARRAY';
    }
    for my $map_key (qw(defaults python sources)) {
        die "ERROR: '$map_key' must be a YAML mapping.\n"
          if defined $cfg->{$map_key} && ref( $cfg->{$map_key} ) ne 'HASH';
    }

    # Phase 2: Detect schema version and merge global defaults.
    my $schema_version
      = defined $cfg->{schema_version}
      ? int( $cfg->{schema_version} )
      : ( defined $cfg->{engines} ? 2 : 1 );

    my %defaults = (
        quant_regex     => '(?i)\\.gguf$',
        exclude_regex   => '',
        archive_engines => 0,
        verify_sources  => ['huggingface'],
        %{ $cfg->{defaults} // {} },
    );

    my @engines;

    # Phase 3: Map v1 `infra:` list into EngineSpec objects.
    if ( defined $cfg->{infra} ) {
        for my $item ( @{ $cfg->{infra} } ) {
            next unless ref($item) eq 'HASH';
            my $id = $item->{id} // $item->{name};
            push @engines,
              AI::SaveTheModels::Config::EngineSpec->new(
                id             => $id,
                driver         => _infer_driver( $id, $item->{driver} ),
                builder        => $item->{builder} // 'cmake',
                repo           => $item->{repo},
                rev            => $item->{rev} // '',
                recursive      => $item->{recursive} ? 1 : 0,
                cmake          => [ @{ $item->{cmake}   // [] } ],
                targets        => [ @{ $item->{targets} // [] } ],
                archive_source => ( $item->{archive_source} // $defaults{archive_engines} ) ? 1 : 0,
              );
        }
    }

    # Phase 4: Map v1 `python:` mapping into a PythonVenv EngineSpec.
    if ( defined $cfg->{python} && %{ $cfg->{python} } ) {
        my $py   = $cfg->{python};
        my %args = (
            id         => $py->{id} // 'python-default',
            driver     => 'PythonVenv',
            builder    => 'python_venv',
            venv_name  => $py->{venv_name} // 'venv',
            torch_pkgs => [ @{ $py->{torch_pkgs} // [] } ],
            extra_pkgs => [ @{ $py->{extra_pkgs} // [] } ],
            use_uv     => $py->{use_uv} ? 1 : 0,
        );
        $args{index_url} = $py->{index_url}
          if defined $py->{index_url} && length $py->{index_url};
        push @engines, AI::SaveTheModels::Config::EngineSpec->new(%args);
    }

    # Phase 5: Map v2 `engines:` list into EngineSpec objects.
    if ( defined $cfg->{engines} ) {
        for my $item ( @{ $cfg->{engines} } ) {
            next unless ref($item) eq 'HASH';
            my $id   = $item->{id} // $item->{name};
            my %args = (
                id              => $id,
                driver          => _infer_driver( $id, $item->{driver} ),
                builder         => $item->{builder} // 'cmake',
                rev             => $item->{rev}     // '',
                recursive       => $item->{recursive} ? 1 : 0,
                cmake           => [ @{ $item->{cmake}           // [] } ],
                targets         => [ @{ $item->{targets}         // [] } ],
                cargo_flags     => [ @{ $item->{cargo_flags}     // [] } ],
                make_args       => [ @{ $item->{make_args}       // [] } ],
                launch_template => [ @{ $item->{launch_template} // [] } ],
                venv_name       => $item->{venv_name} // 'venv',
                torch_pkgs      => [ @{ $item->{torch_pkgs} // [] } ],
                extra_pkgs      => [ @{ $item->{extra_pkgs} // [] } ],
                use_uv         => $item->{use_uv}                                           ? 1 : 0,
                archive_source => ( $item->{archive_source} // $defaults{archive_engines} ) ? 1 : 0,
                env            => { %{ $item->{env} // {} } },
            );
            for my $opt (qw(repo release_url sha256 binary alien_module index_url)) {
                $args{$opt} = $item->{$opt}
                  if defined $item->{$opt} && length $item->{$opt};
            }
            push @engines, AI::SaveTheModels::Config::EngineSpec->new(%args);
        }
    }

    # Phase 6: Map `models:` entries (v1 and v2 compatible) into ModelSpec objects.
    my @models;
    for my $item ( @{ $cfg->{models} // [] } ) {
        next unless ref($item) eq 'HASH';
        my %args = (
            id     => $item->{id},
            tier   => $item->{tier} // 'default',
            kind   => $item->{kind},
            source => _infer_source($item),
            rev    => $item->{rev}   // 'main',
            flags  => $item->{flags} // '',
            files  => [ @{ $item->{files} // [] } ],
        );
        for my $opt (
            qw(
            engine repo model model_url filename sha256
            quant_regex exclude_regex default_quant mmproj
            vae_url vae_sha256 clip_l_url clip_l_sha256
            t5xxl_url t5xxl_sha256 license
            )
          )
        {
            $args{$opt} = $item->{$opt}
              if defined $item->{$opt} && length $item->{$opt};
        }
        push @models, AI::SaveTheModels::Config::ModelSpec->new(%args);
    }

    return AI::SaveTheModels::Config::Schema->new(
        schema_version => $schema_version,
        source_file    => $source_file,
        defaults       => \%defaults,
        sources        => { %{ $cfg->{sources} // {} } },
        engines        => \@engines,
        models         => \@models,
    );
}

#-----------------------------------------------------------------------------
# Purpose : Format candidate model HashRefs as safely escaped YAML list items
#           with optional sanitized `# license:` annotations.
# Args    : $class   - Package name.
#           $entries - ArrayRef of candidate model HashRefs.
# Returns : YAML snippet Str ready for writing or appending under `models:`.
# Throws  : None.
#-----------------------------------------------------------------------------
sub format_candidate_entries ( $class, $entries ) {
    my $yaml_snippet = '';
    for my $e (@$entries) {
        if ( defined $e->{license} && length $e->{license} ) {
            my $lic = lc( sanitize_print( $e->{license} ) );
            $yaml_snippet .= "  # license: $lic\n"
              if $lic =~ /\A[a-z0-9.+_-]+\z/;
        }
        for my $k (qw(id tier kind source engine repo default_quant flags)) {
            next unless defined $e->{$k} && length $e->{$k};
            my $pfx = ( $k eq 'id' ) ? '  - ' : '    ';
            $yaml_snippet .= "$pfx$k: " . yaml_escape( $e->{$k} ) . "\n";
        }
        $yaml_snippet .= "\n";
    }
    return $yaml_snippet;
}

#-----------------------------------------------------------------------------
# Purpose : Write a standalone YAML candidates file (`models:` root) atomically.
# Args    : $class    - Package name.
#           $out_path - Destination file path (refuses symlinks).
#           $entries  - ArrayRef of candidate model HashRefs.
# Returns : The written `$out_path`.
# Throws  : Dies on symlink target or atomic write failure.
#-----------------------------------------------------------------------------
sub write_candidates ( $class, $out_path, $entries ) {
    my $snippet = $class->format_candidate_entries($entries);
    atomic_write_raw( $out_path, "models:\n" . $snippet );
    return $out_path;
}

#-----------------------------------------------------------------------------
# Purpose : Lock-safely append formatted model entries to the final `models:`
#           section of an existing config file while preserving comments.
# Args    : $class       - Package name.
#           $config_path - Target `ai_config.yaml` path (must not be symlink).
#           $entries     - ArrayRef of candidate model HashRefs to append.
#           %opts        - Optional named arguments:
#                          banner => Str comment line inserted before entries
# Returns : Integer count of appended entries (0 if `$entries` is empty).
# Throws  : Dies if `$config_path` is a symlink, final top-level key is not
#           `models`, post-append validation fails, or atomic write fails.
#-----------------------------------------------------------------------------
sub append_models ( $class, $config_path, $entries, %opts ) {
    return 0 unless @$entries;
    assert_not_symlink($config_path);

    my $lock_path = "$config_path.lock";
    return with_locks(
        [$lock_path],
        sub {
            # Phase 1: Slurp under lock and ensure `models:` is the final top-level key.
            my $orig = _slurp_config_file($config_path);

            my $last_top    = '';
            my $last_top_ln = '';
            while ( $orig =~ /^([A-Za-z_][A-Za-z0-9_-]*)\s*:(.*)$/mg ) {
                $last_top    = $1;
                $last_top_ln = $2;
            }
            die "ERROR: Cannot safely append to '$config_path': "
              . "final top-level YAML key is '$last_top', expected 'models'.\n"
              unless $last_top eq 'models';

            # Phase 2: Reopen an emptied `models: []` flow list back into block form.
            if ( $last_top_ln =~ /\A\s*\[\s*\]\s*(#.*)?\r?\z/ ) {
                my $comment = defined($1) ? " $1" : '';
                $orig =~ s/^(models\s*:)\s*\[\s*\]\s*(?:#.*)?\r?$/$1$comment/m;
            }

            # Phase 3: Append sanitized banner + entries, re-parse, and write atomically.
            my $banner = $opts{banner} // '# Added by stm scan (permissive licenses)';
            $banner = sanitize_print($banner);
            my $snippet = $class->format_candidate_entries($entries);
            my $sep     = ( length($orig) && substr( $orig, -1 ) ne "\n" ) ? "\n\n" : "\n";
            my $updated = $orig . $sep . "$banner\n" . $snippet;

            # Validate parseability before writing
            $class->load_string( $updated, source_file => $config_path );
            atomic_write_raw( $config_path, $updated );
            return scalar(@$entries);
        }
    );
}

# Build a deterministic canonical-JSON encoder for structural diff checks.
sub _canonical_json () {
    return JSON::MaybeXS->new( utf8 => 1, canonical => 1 );
}

#-----------------------------------------------------------------------------
# Purpose : Serialize selected attributes of a spec object to canonical JSON
#           for exact post-excision equivalence checking.
# Args    : $obj       - EngineSpec or ModelSpec instance.
#           $attrs_ref - ArrayRef[Str] of accessor names to include.
# Returns : UTF-8 canonical JSON Str.
# Throws  : Dies on JSON encoding errors.
#-----------------------------------------------------------------------------
sub _serialize_spec ( $obj, $attrs_ref ) {
    my %h;
    for my $a (@$attrs_ref) {
        $h{$a} = $obj->$a;
    }
    return _canonical_json()->encode( \%h );
}

#-----------------------------------------------------------------------------
# Purpose : Lock-safely excise named model and/or engine blocks from an
#           `ai_config.yaml` file while preserving comments and verifying full
#           semantic equivalence of every surviving section and entry.
# Args    : $class       - Package name.
#           $config_path - Target `ai_config.yaml` path (must not be symlink).
#           %opts        - Optional named arguments:
#                          model_ids  => ArrayRef[Str] model IDs to remove
#                          engine_ids => ArrayRef[Str] engine IDs to remove
# Returns : HashRef with keys:
#           changed         => Bool (1 if file modified, 0 if no match)
#           removed_models  => ArrayRef[Str] excised model IDs
#           removed_engines => ArrayRef[Str] excised engine IDs
# Throws  : Dies on symlink/missing file, v1 `python:` removal attempt, inline
#           flow sequences, YAML anchors/aliases in excised blocks, parse
#           errors, or any post-excision semantic mismatch.
#-----------------------------------------------------------------------------
sub remove_entries ( $class, $config_path, %opts ) {
    my %want_models  = map { $_ => 1 } grep { defined && length } @{ $opts{model_ids}  // [] };
    my %want_engines = map { $_ => 1 } grep { defined && length } @{ $opts{engine_ids} // [] };

    return { changed => 0, removed_models => [], removed_engines => [] }
      unless %want_models || %want_engines;

    assert_not_symlink($config_path);
    die "ERROR: Config file '$config_path' does not exist.\n"
      unless -f $config_path;

    my $lock_path = "$config_path.lock";
    return with_locks(
        [$lock_path],
        sub {
            # Phase 1: Slurp and parse baseline Schema under lock, preserving EOL style.
            my $orig   = _slurp_config_file($config_path);
            my $before = $class->load_string( $orig, source_file => $config_path );

            my $nl              = ( $orig =~ /\r\n/ ) ? "\r\n" : "\n";
            my $has_trailing_nl = ( $orig =~ /\n\z/ ) ? 1      : 0;

            my @lines = split /\r?\n/, $orig, -1;    # -1 retains trailing empty fields
            pop @lines if $has_trailing_nl && @lines && $lines[-1] eq '';

            # Phase 2: Index column-0 top-level YAML mapping sections.
            my @sections;
            for my $i ( 0 .. $#lines ) {
                if ( $lines[$i] =~ /\A([A-Za-z_][A-Za-z0-9_-]*)\s*:(.*)\z/ ) {
                    push @sections,
                      { name  => $1,
                        rest  => $2,
                        start => $i,
                      };
                }
            }
            for my $idx ( 0 .. $#sections ) {
                $sections[$idx]{end}
                  = ( $idx < $#sections ) ? ( $sections[ $idx + 1 ]{start} - 1 ) : $#lines;
            }

            # Check for v1 top-level `python:` mapping removal attempt
            if ( $want_engines{'python-default'} ) {
                my $has_py_sec  = grep { $_->{name} eq 'python' } @sections;
                my $has_eng_sec = grep { $_->{name} eq 'engines' } @sections;
                if ( $has_py_sec && !$has_eng_sec ) {
                    die "ERROR: Cannot auto-remove v1 top-level 'python:' mapping from "
                      . "'$config_path' with --from-config; edit 'python:' manually or migrate to v2 'engines:'.\n";
                }
            }

            # Phase 3: Locate target block-sequence entries and mark excised lines.
            my %drop_line;
            my ( @removed_m, @removed_e );
            my $ypp = YAML::PP->new(
                boolean        => 'perl',
                cyclic_refs    => 'fatal',
                duplicate_keys => 0,
            );

            for my $sec (@sections) {
                my $sname        = $sec->{name};
                my $is_model_sec = ( $sname eq 'models' && %want_models );
                my $is_engine_sec
                  = ( ( $sname eq 'engines' || $sname eq 'infra' ) && %want_engines );
                next unless $is_model_sec || $is_engine_sec;

                my $rest = $sec->{rest};
                if ( $rest !~ /\A\s*(?:#.*)?\z/ ) {
                    # Empty inline list `models: []` has nothing to remove
                    next if $rest =~ /\A\s*\[\s*\]\s*(?:#.*)?\z/;
                    die
                      "ERROR: Refusing --from-config edit on inline flow sequence '$sname:' in '$config_path'.\n";
                }

                my $s_from = $sec->{start} + 1;
                my $s_to   = $sec->{end};
                next if $s_from > $s_to;

                # Detect indentation of top-level sequence dashes in this section
                my $item_indent;
                for my $i ( $s_from .. $s_to ) {
                    next if $lines[$i] =~ /\A\s*(?:#|\z)/;
                    if ( $lines[$i] =~ /\A(\s*)-(?:\s|\z)/ ) {
                        $item_indent = $1;
                        last;
                    }
                }
                next unless defined $item_indent;

                my @item_starts;
                for my $i ( $s_from .. $s_to ) {
                    if ( $lines[$i] =~ /\A\Q$item_indent\E-(?:\s|\z)/ ) {
                        push @item_starts, $i;
                    }
                }
                next unless @item_starts;

                my $kept_count    = 0;
                my $removed_count = 0;

                for my $k ( 0 .. $#item_starts ) {
                    my $istart = $item_starts[$k];
                    my $iend   = ( $k < $#item_starts ) ? ( $item_starts[ $k + 1 ] - 1 ) : $s_to;

                # Exclude trailing blank lines and full-line comments belonging to next item/section
                    my $body_end = $iend;
                    while ( $body_end > $istart && $lines[$body_end] =~ /\A\s*(?:#|\z)/ ) {
                        $body_end--;
                    }

                    my $frag = join( "\n", @lines[ $istart .. $body_end ] );
                    if ( $frag =~ /(?:^|\s)[&*][A-Za-z_][A-Za-z0-9_-]*/ ) {
                        die "ERROR: Refusing --from-config edit on '$config_path': "
                          . "YAML anchors or aliases detected in '$sname' entry.\n";
                    }

                    my $parsed = eval { $ypp->load_string("$sname:\n$frag\n") };
                    die
                      "ERROR: Failed to parse individual '$sname' YAML block in '$config_path': $@"
                      if $@
                      || ref($parsed) ne 'HASH'
                      || ref( $parsed->{$sname} ) ne 'ARRAY'
                      || !@{ $parsed->{$sname} };

                    my $entry_hash = $parsed->{$sname}[0];
                    next unless ref($entry_hash) eq 'HASH';
                    my $id = $entry_hash->{id} // $entry_hash->{name} // '';

                    my $should_remove = $is_model_sec ? $want_models{$id} : $want_engines{$id};
                    if ($should_remove) {
                        $removed_count++;
                        push( @removed_m, $id ) if $is_model_sec;
                        push( @removed_e, $id ) if $is_engine_sec;

                        $drop_line{$_} = 1 for ( $istart .. $body_end );

                        # Also drop an immediately preceding `# license: ...` comment line
                        if (   $istart > $s_from
                            && !$drop_line{ $istart - 1 }
                            && $lines[ $istart - 1 ] =~ /\A\s*#\s*license\s*:/i )
                        {
                            $drop_line{ $istart - 1 } = 1;
                        }

                        # Drop at most one adjacent blank separator line after the excised block
                        if (   $body_end + 1 <= $iend
                            && $lines[ $body_end + 1 ] =~ /\A\s*\z/ )
                        {
                            $drop_line{ $body_end + 1 } = 1;
                        }
                    }
                    else {
                        $kept_count++;
                    }
                }

                # If every item in this list section was removed, emit `section: []`
                if ( $removed_count > 0 && $kept_count == 0 ) {
                    my $comment = '';
                    if ( $lines[ $sec->{start} ] =~ /\A[A-Za-z_][A-Za-z0-9_-]*\s*:\s*(#.*)\z/ ) {
                        $comment = " $1";
                    }
                    $lines[ $sec->{start} ] = "$sname: []$comment";
                }
            }

            if ( !@removed_m && !@removed_e ) {
                return { changed => 0, removed_models => [], removed_engines => [] };
            }

            # Phase 4: Reassemble surviving lines and verify full semantic equivalence
            # against `$before` before atomically replacing `$config_path`.
            # DEFENSIVE: Fail closed if canonical-JSON representations of defaults,
            # sources, or any surviving ModelSpec/EngineSpec differ by even one field.
            my @kept_lines = map { $lines[$_] } grep { !$drop_line{$_} } ( 0 .. $#lines );
            my $updated    = join( $nl, @kept_lines ) . ( $has_trailing_nl ? $nl : '' );

            # Full semantic equivalence validation before touching disk (fail closed!)
            my $after = $class->load_string( $updated, source_file => $config_path );

            my $j = _canonical_json();
            die "ERROR: Post-excision validation failed: 'defaults' changed unexpectedly.\n"
              unless $j->encode( $after->defaults ) eq $j->encode( $before->defaults );
            die "ERROR: Post-excision validation failed: 'sources' changed unexpectedly.\n"
              unless $j->encode( $after->sources ) eq $j->encode( $before->sources );

            my @exp_models = grep { !$want_models{ $_->id } } @{ $before->models };
            my @got_models = @{ $after->models };
            die "ERROR: Post-excision validation failed: surviving model count mismatch "
              . '(got '
              . scalar(@got_models)
              . ', expected '
              . scalar(@exp_models) . ").\n"
              unless scalar(@got_models) == scalar(@exp_models);

            for my $i ( 0 .. $#exp_models ) {
                die "ERROR: Post-excision validation failed: surviving model '"
                  . $exp_models[$i]->id
                  . "' altered.\n"
                  unless _serialize_spec( $got_models[$i], \@MODEL_COMPARE_ATTRS ) eq
                  _serialize_spec( $exp_models[$i], \@MODEL_COMPARE_ATTRS );
            }

            my @exp_engines = grep { !$want_engines{ $_->id } } @{ $before->engines };
            my @got_engines = @{ $after->engines };
            die "ERROR: Post-excision validation failed: surviving engine count mismatch "
              . '(got '
              . scalar(@got_engines)
              . ', expected '
              . scalar(@exp_engines) . ").\n"
              unless scalar(@got_engines) == scalar(@exp_engines);
            for my $i ( 0 .. $#exp_engines ) {
                die "ERROR: Post-excision validation failed: surviving engine '"
                  . $exp_engines[$i]->id
                  . "' altered.\n"
                  unless _serialize_spec( $got_engines[$i], \@ENGINE_COMPARE_ATTRS ) eq
                  _serialize_spec( $exp_engines[$i], \@ENGINE_COMPARE_ATTRS );
            }

            atomic_write_raw( $config_path, $updated );

            return {
                changed         => 1,
                removed_models  => \@removed_m,
                removed_engines => \@removed_e,
            };
        }
    );
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Config::Loader - YAML::PP config loader with v1 compatibility and comment-preserving append/remove

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Config::Loader>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Config::Loader;

    my $schema = AI::SaveTheModels::Config::Loader->load_file('ai_config.yaml');

    # Append newly discovered candidate models under <config>.lock
    my $added = AI::SaveTheModels::Config::Loader->append_models(
        'ai_config.yaml',
        [
            {
                id      => 'example-llm',
                tier    => 'small',
                kind    => 'hf_gguf',
                source  => 'huggingface',
                repo    => 'org/example-GGUF',
                license => 'apache-2.0',
            },
        ],
    );

    # Excise model or engine entries while preserving comments
    my $res = AI::SaveTheModels::Config::Loader->remove_entries(
        'ai_config.yaml',
        model_ids => ['example-llm'],
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Config::Loader> loads v1 (C<infra:> + C<python:>) and v2
(C<engines:>) C<ai_config.yaml> documents into validated
L<AI::SaveTheModels::Config::Schema> objects containing
L<AI::SaveTheModels::Config::EngineSpec> and
L<AI::SaveTheModels::Config::ModelSpec> instances.

To mitigate oversized input and YAML alias-expansion denial-of-service attacks
(C<SEC-11>, C<SEC-18>), the loader enforces:

=over 4

=item *

B<Symlink-safe bounded reads:> C<load_file> opens configuration files with
C<O_NOFOLLOW> via L<AI::SaveTheModels::Security/sysopen_nosymlink_ro> and
enforces a 16 MiB (C<16_777_216> bytes) maximum size both via C<-s $fh> and by
reading at most C<cap + 1> bytes.

=item *

B<Strict C<YAML::PP> configuration:> Both C<load_string> and C<remove_entries>
instantiate C<YAML::PP> with C<< boolean => 'perl' >>,
C<< cyclic_refs => 'fatal' >>, and C<< duplicate_keys => 0 >>.

=item *

B<DAG complexity guard:> C<from_hashref> walks the decoded structure enforcing
a maximum nesting depth of C<64>, an expanded node budget of C<100,000>, and
active-stack cycle detection.

=back

For safe in-place editing, C<append_models> and C<remove_entries> acquire an
exclusive lock on C<< <config_path>.lock >> via
L<AI::SaveTheModels::Platform/with_locks>, preserve comments and original line
endings, validate the resulting YAML before writing, and replace the file
atomically via L<AI::SaveTheModels::Security/atomic_write_raw>.

=head1 ATTRIBUTES

None. All public methods are invoked as class methods.

=head1 SUBROUTINES/METHODS

=over 4

=item C<< AI::SaveTheModels::Config::Loader->load_file($file) >>

Reads C<$file> via C<O_NOFOLLOW> with the 16 MiB cap and delegates to
C<load_string( $raw_yaml, source_file =E<gt> "$file" )>.

=item C<< AI::SaveTheModels::Config::Loader->load_string( $yaml_text, %opts ) >>

Validates C<$yaml_text> length (E<lt>= 16 MiB), parses with strict C<YAML::PP>
settings (C<cyclic_refs =E<gt> 'fatal'>, C<duplicate_keys =E<gt> 0>), ensures
the root is a mapping, and delegates to C<from_hashref>. Accepts optional
C<source_file>.

=item C<< AI::SaveTheModels::Config::Loader->from_hashref( $cfg, %opts ) >>

Runs the depth-64 / 100,000-node DAG complexity guard, validates top-level
section shapes (lists: C<infra>, C<engines>, C<models>; mappings: C<defaults>,
C<python>, C<sources>), normalizes v1 and v2 schemas, and returns an
L<AI::SaveTheModels::Config::Schema>. Accepts optional C<source_file>.

=item C<< AI::SaveTheModels::Config::Loader->format_candidate_entries($entries) >>

Formats an arrayref of candidate model hashrefs into escaped YAML list items
suitable for inclusion under C<models:>, adding sanitized C<# license: ...>
comments when valid SPDX-style tokens are present.

=item C<< AI::SaveTheModels::Config::Loader->write_candidates( $out_path, $entries ) >>

Atomically writes a standalone YAML document beginning with C<models:> and the
formatted candidate entries to C<$out_path>. Returns C<$out_path>.

=item C<< AI::SaveTheModels::Config::Loader->append_models( $config_path, $entries, %opts ) >>

Under C<< <config_path>.lock >>, appends formatted model entries to the final
top-level C<models:> section (expanding C<models: []> back to block form when
needed), sanitizes the optional C<banner> comment (default
C<'# Added by stm scan (permissive licenses)'>), re-parses to confirm
validity, and atomically overwrites C<$config_path>. Returns the number of
entries appended.

=item C<< AI::SaveTheModels::Config::Loader->remove_entries( $config_path, %opts ) >>

Under C<< <config_path>.lock >>, excises matching entries specified via
C<model_ids> and/or C<engine_ids> from block-style C<models:>, C<engines:>, or
C<infra:> sections (dropping adjacent C<# license:> comment lines and at most
one trailing blank separator line, and collapsing emptied lists to C<[]>).
Verifies exact canonical-JSON equality of C<defaults>, C<sources>, and every
surviving C<ModelSpec> and C<EngineSpec> before writing atomically. Returns a
hashref with keys C<changed>, C<removed_models>, and C<removed_engines>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Config file 'E<lt>fileE<gt>' exceeds maximum allowed size (16777216 bytes).>

Thrown when a configuration file or YAML string exceeds the 16 MiB cap.

=item C<ERROR: YAML configuration exceeds maximum nesting depth (64).>

Thrown by the DAG guard when nesting exceeds 64 levels.

=item C<ERROR: YAML configuration exceeds maximum expanded node budget (100000).>

Thrown by the DAG guard when total expanded nodes exceed 100,000.

=item C<ERROR: Cyclic YAML reference detected in configuration.>

Thrown when a cyclic YAML reference is encountered.

=item C<ERROR: Cannot parse YAML ...>

Thrown on YAML syntax errors, duplicate mapping keys, or cyclic references
rejected by C<YAML::PP>.

=item C<ERROR: Cannot safely append to 'E<lt>pathE<gt>': final top-level YAML key is '...', expected 'models'.>

Thrown by C<append_models> when C<models:> is not the last top-level key.

=item C<ERROR: Cannot auto-remove v1 top-level 'python:' mapping ...>

Thrown by C<remove_entries> when asked to remove C<python-default> from a v1
config lacking a v2 C<engines:> section.

=item C<ERROR: Refusing --from-config edit on inline flow sequence ...> / C<YAML anchors or aliases detected ...>

Thrown by C<remove_entries> when block-level excision would be unsafe.

=item C<ERROR: Post-excision validation failed: ...>

Fail-closed guard thrown before writing if canonical-JSON comparison detects
any unintended mutation to C<defaults>, C<sources>, or surviving specs.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables directly. Lockfiles are created as
C<< <config_path>.lock >> alongside the edited configuration file during
C<append_models> and C<remove_entries>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<Scalar::Util>.

=item *

CPAN modules: L<Moo>, L<JSON::MaybeXS>, L<Path::Tiny>, L<YAML::PP>.

=item *

Distribution modules: L<AI::SaveTheModels::Config::EngineSpec>,
L<AI::SaveTheModels::Config::ModelSpec>, L<AI::SaveTheModels::Config::Schema>,
L<AI::SaveTheModels::Platform>, L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

C<append_models> requires C<models:> to be the final top-level YAML key.

=item *

C<remove_entries> intentionally refuses to edit inline flow sequences
(except empty C<[]>) and entries containing YAML anchors or aliases (C<&>/C<*>).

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

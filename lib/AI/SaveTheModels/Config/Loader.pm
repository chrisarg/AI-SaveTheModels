package AI::SaveTheModels::Config::Loader;
# ABSTRACT: YAML::PP config loader with v1 compatibility and comment-preserving append/remove

use v5.36;

# VERSION

use Moo;
use JSON::MaybeXS ();
use Path::Tiny qw(path);
use Scalar::Util qw(refaddr);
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

sub _infer_driver ( $name, $explicit = undef ) {
    return $explicit if defined $explicit && length $explicit;
    return $DRIVER_BY_NAME{ lc( $name // '' ) } // 'Generic';
}

sub _infer_source ($raw) {
    return $raw->{source} if defined $raw->{source} && length $raw->{source};
    my $kind = $raw->{kind} // '';
    return 'whisper'    if $kind eq 'whisper';
    return 'direct_url' if $kind eq 'direct_url';
    return 'direct_url' if $kind eq 'sd_single' && !$raw->{repo};
    return 'huggingface';
}

sub _check_yaml_complexity ( $node, $depth = 0, $budget_ref = undef, $stack = undef ) {
    my $budget = $budget_ref // \( my $cnt = 0 );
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
    my $n        = read( $fh, $raw_yaml, $MAX_CONFIG_BYTES + 1 );
    close $fh;
    die "ERROR: Cannot read '$file': $!\n" unless defined $n;
    die "ERROR: Config file '$file' exceeds maximum allowed size ($MAX_CONFIG_BYTES bytes).\n"
      if length($raw_yaml) > $MAX_CONFIG_BYTES;
    return $raw_yaml;
}

sub load_file ( $class, $file ) {
    die "ERROR: Config file path is required.\n"
      unless defined $file && length $file;
    my $raw_yaml = _slurp_config_file($file);
    return $class->load_string( $raw_yaml, source_file => "$file" );
}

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
        die "ERROR: Cannot parse YAML"
          . ( length($source_file) ? " '$source_file'" : '' ) . ": $@";
    }
    die "ERROR: Configuration root must be a YAML mapping.\n"
      unless ref($cfg) eq 'HASH';

    return $class->from_hashref( $cfg, source_file => $source_file );
}

sub from_hashref ( $class, $cfg, %opts ) {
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

    my $schema_version =
      defined $cfg->{schema_version}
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

    # Map v1 `infra:` list into EngineSpec objects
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

    # Map v1 `python:` mapping into a PythonVenv EngineSpec
    if ( defined $cfg->{python} && %{ $cfg->{python} } ) {
        my $py   = $cfg->{python};
        my %args = (
            id         => $py->{id}        // 'python-default',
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

    # Map v2 `engines:` list into EngineSpec objects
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
                use_uv          => $item->{use_uv} ? 1 : 0,
                archive_source  => ( $item->{archive_source} // $defaults{archive_engines} ) ? 1 : 0,
                env             => { %{ $item->{env} // {} } },
            );
            for my $opt (qw(repo release_url sha256 binary alien_module index_url)) {
                $args{$opt} = $item->{$opt}
                  if defined $item->{$opt} && length $item->{$opt};
            }
            push @engines, AI::SaveTheModels::Config::EngineSpec->new(%args);
        }
    }

    # Map `models:` entries (v1 and v2 compatible)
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

sub write_candidates ( $class, $out_path, $entries ) {
    my $snippet = $class->format_candidate_entries($entries);
    atomic_write_raw( $out_path, "models:\n" . $snippet );
    return $out_path;
}

sub append_models ( $class, $config_path, $entries, %opts ) {
    return 0 unless @$entries;
    assert_not_symlink($config_path);

    my $lock_path = "$config_path.lock";
    return with_locks(
        [$lock_path],
        sub {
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

            # If models was previously emptied to `models: []`, convert back to block header
            if ( $last_top_ln =~ /\A\s*\[\s*\]\s*(#.*)?\r?\z/ ) {
                my $comment = defined($1) ? " $1" : '';
                $orig =~ s/^(models\s*:)\s*\[\s*\]\s*(?:#.*)?\r?$/$1$comment/m;
            }

            my $banner  = $opts{banner} // '# Added by stm scan (permissive licenses)';
            $banner     = sanitize_print($banner);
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

sub _canonical_json () {
    return JSON::MaybeXS->new( utf8 => 1, canonical => 1 );
}

sub _serialize_spec ( $obj, $attrs_ref ) {
    my %h;
    for my $a (@$attrs_ref) {
        $h{$a} = $obj->$a;
    }
    return _canonical_json()->encode( \%h );
}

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
            my $orig   = _slurp_config_file($config_path);
            my $before = $class->load_string( $orig, source_file => $config_path );

            my $nl              = ( $orig =~ /\r\n/ ) ? "\r\n" : "\n";
            my $has_trailing_nl = ( $orig =~ /\n\z/ ) ? 1      : 0;

            my @lines = split /\r?\n/, $orig, -1;
            pop @lines if $has_trailing_nl && @lines && $lines[-1] eq '';

            # Index top-level YAML mapping keys at column 0
            my @sections;
            for my $i ( 0 .. $#lines ) {
                if ( $lines[$i] =~ /\A([A-Za-z_][A-Za-z0-9_-]*)\s*:(.*)\z/ ) {
                    push @sections, {
                        name  => $1,
                        rest  => $2,
                        start => $i,
                    };
                }
            }
            for my $idx ( 0 .. $#sections ) {
                $sections[$idx]{end} =
                  ( $idx < $#sections ) ? ( $sections[ $idx + 1 ]{start} - 1 ) : $#lines;
            }

            # Check for v1 top-level `python:` mapping removal attempt
            if ( $want_engines{'python-default'} ) {
                my $has_py_sec = grep { $_->{name} eq 'python' } @sections;
                my $has_eng_sec = grep { $_->{name} eq 'engines' } @sections;
                if ( $has_py_sec && !$has_eng_sec ) {
                    die "ERROR: Cannot auto-remove v1 top-level 'python:' mapping from "
                      . "'$config_path' with --from-config; edit 'python:' manually or migrate to v2 'engines:'.\n";
                }
            }

            my %drop_line;
            my ( @removed_m, @removed_e );
            my $ypp = YAML::PP->new(
                boolean        => 'perl',
                cyclic_refs    => 'fatal',
                duplicate_keys => 0,
            );

            for my $sec (@sections) {
                my $sname = $sec->{name};
                my $is_model_sec  = ( $sname eq 'models' && %want_models );
                my $is_engine_sec = ( ( $sname eq 'engines' || $sname eq 'infra' ) && %want_engines );
                next unless $is_model_sec || $is_engine_sec;

                my $rest = $sec->{rest};
                if ( $rest !~ /\A\s*(?:#.*)?\z/ ) {
                    # Empty inline list `models: []` has nothing to remove
                    next if $rest =~ /\A\s*\[\s*\]\s*(?:#.*)?\z/;
                    die "ERROR: Refusing --from-config edit on inline flow sequence '$sname:' in '$config_path'.\n";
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
                    die "ERROR: Failed to parse individual '$sname' YAML block in '$config_path': $@"
                      if $@ || ref($parsed) ne 'HASH' || ref( $parsed->{$sname} ) ne 'ARRAY' || !@{ $parsed->{$sname} };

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

            my @kept_lines = map { $lines[$_] } grep { !$drop_line{$_} } ( 0 .. $#lines );
            my $updated    = join( $nl, @kept_lines ) . ( $has_trailing_nl ? $nl : '' );

            # Full semantic equivalence validation before touching disk (fail closed!)
            my $after = $class->load_string( $updated, source_file => $config_path );

            my $j = _canonical_json();
            die "ERROR: Post-excision validation failed: 'defaults' changed unexpectedly.\n"
              unless $j->encode( $after->defaults ) eq $j->encode( $before->defaults );
            die "ERROR: Post-excision validation failed: 'sources' changed unexpectedly.\n"
              unless $j->encode( $after->sources ) eq $j->encode( $before->sources );

            my @exp_models  = grep { !$want_models{ $_->id } } @{ $before->models };
            my @got_models  = @{ $after->models };
            die "ERROR: Post-excision validation failed: surviving model count mismatch "
              . '(got ' . scalar(@got_models) . ', expected ' . scalar(@exp_models) . ").\n"
              unless scalar(@got_models) == scalar(@exp_models);
            for my $i ( 0 .. $#exp_models ) {
                die "ERROR: Post-excision validation failed: surviving model '"
                  . $exp_models[$i]->id . "' altered.\n"
                  unless _serialize_spec( $got_models[$i], \@MODEL_COMPARE_ATTRS )
                  eq _serialize_spec( $exp_models[$i], \@MODEL_COMPARE_ATTRS );
            }

            my @exp_engines = grep { !$want_engines{ $_->id } } @{ $before->engines };
            my @got_engines = @{ $after->engines };
            die "ERROR: Post-excision validation failed: surviving engine count mismatch "
              . '(got ' . scalar(@got_engines) . ', expected ' . scalar(@exp_engines) . ").\n"
              unless scalar(@got_engines) == scalar(@exp_engines);
            for my $i ( 0 .. $#exp_engines ) {
                die "ERROR: Post-excision validation failed: surviving engine '"
                  . $exp_engines[$i]->id . "' altered.\n"
                  unless _serialize_spec( $got_engines[$i], \@ENGINE_COMPARE_ATTRS )
                  eq _serialize_spec( $exp_engines[$i], \@ENGINE_COMPARE_ATTRS );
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

=head1 NAME

AI::SaveTheModels::Config::Loader - YAML::PP configuration loader and comment-preserving editor

=head1 DESCRIPTION

Loads v1 and v2 C<ai_config.yaml> files into validated
L<AI::SaveTheModels::Config::Schema> objects, transparently translating v1
C<infra:> and C<python:> sections into v2 C<EngineSpec> records. Also provides
lock-protected (C<< <config>.lock >>), atomic, comment-preserving C<models:>
appending and C<--from-config> entry excision with surviving-entry semantic
equivalence verification.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

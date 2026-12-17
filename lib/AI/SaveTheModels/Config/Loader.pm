package AI::SaveTheModels::Config::Loader;
# ABSTRACT: YAML::PP config loader with v1 compatibility and comment-preserving append

use v5.36;

# VERSION

use Moo;
use Fcntl qw(:flock);
use Path::Tiny qw(path);
use YAML::PP;

use AI::SaveTheModels::Config::EngineSpec;
use AI::SaveTheModels::Config::ModelSpec;
use AI::SaveTheModels::Config::Schema;
use AI::SaveTheModels::Security qw(
  assert_not_symlink
  atomic_write_raw
  sanitize_print
  yaml_escape
);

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

sub _infer_driver ( $name, $explicit = undef ) {
    return $explicit if defined $explicit && length $explicit;
    return $DRIVER_BY_NAME{ lc( $name // '' ) } // 'Generic';
}

sub _infer_source ( $raw ) {
    return $raw->{source} if defined $raw->{source} && length $raw->{source};
    my $kind = $raw->{kind} // '';
    return 'whisper'    if $kind eq 'whisper';
    return 'direct_url' if $kind eq 'direct_url';
    return 'direct_url' if $kind eq 'sd_single' && !$raw->{repo};
    return 'huggingface';
}

sub load_file ( $class, $file ) {
    die "ERROR: Config file path is required.\n"
      unless defined $file && length $file;
    my $p = path($file);
    die "ERROR: Cannot read '$file': file does not exist.\n"
      unless $p->exists;
    my $raw_yaml = $p->slurp_raw;
    return $class->load_string( $raw_yaml, source_file => $p->stringify );
}

sub load_string ( $class, $yaml_text, %opts ) {
    my $source_file = $opts{source_file} // '';
    my $ypp         = YAML::PP->new( boolean => 'perl' );
    my $cfg         = eval { $ypp->load_string($yaml_text) };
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
        my $py = $cfg->{python};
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
            my $id = $item->{id} // $item->{name};
            my %args = (
                id             => $id,
                driver         => _infer_driver( $id, $item->{driver} ),
                builder        => $item->{builder} // 'cmake',
                rev            => $item->{rev} // '',
                recursive      => $item->{recursive} ? 1 : 0,
                cmake          => [ @{ $item->{cmake}           // [] } ],
                targets        => [ @{ $item->{targets}         // [] } ],
                cargo_flags    => [ @{ $item->{cargo_flags}     // [] } ],
                make_args      => [ @{ $item->{make_args}       // [] } ],
                launch_template => [ @{ $item->{launch_template} // [] } ],
                venv_name      => $item->{venv_name} // 'venv',
                torch_pkgs     => [ @{ $item->{torch_pkgs} // [] } ],
                extra_pkgs     => [ @{ $item->{extra_pkgs} // [] } ],
                use_uv         => $item->{use_uv} ? 1 : 0,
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

    open my $rfh, '<:raw', $config_path
      or die "ERROR: Cannot read '$config_path': $!\n";
    flock( $rfh, LOCK_EX );
    local $/;
    my $orig = <$rfh> // '';
    close $rfh;

    my $last_top = '';
    while ( $orig =~ /^([A-Za-z_][A-Za-z0-9_-]*)\s*:/mg ) {
        $last_top = $1;
    }
    die "ERROR: Cannot safely append to '$config_path': "
      . "final top-level YAML key is '$last_top', expected 'models'.\n"
      unless $last_top eq 'models';

    my $banner = $opts{banner} // '# Added by stm scan (permissive licenses)';
    $banner = sanitize_print($banner);
    my $snippet = $class->format_candidate_entries($entries);
    my $sep     = ( length($orig) && substr( $orig, -1 ) ne "\n" ) ? "\n\n" : "\n";
    my $updated = $orig . $sep . "$banner\n" . $snippet;

    atomic_write_raw( $config_path, $updated );
    return scalar(@$entries);
}

=head1 NAME

AI::SaveTheModels::Config::Loader - YAML::PP configuration loader and comment-preserving appender

=head1 DESCRIPTION

Loads v1 and v2 C<ai_config.yaml> files into validated
L<AI::SaveTheModels::Config::Schema> objects, transparently translating v1
C<infra:> and C<python:> sections into v2 C<EngineSpec> records. Also provides
atomic, lock-protected, comment-preserving C<models:> appending.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

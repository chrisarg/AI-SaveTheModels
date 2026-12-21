package AI::SaveTheModels;
# ABSTRACT: Discover, archive, cryptographically verify, and run open-weight AI models locally

use v5.36;

# VERSION

use Moo;
use Feature::Compat::Try;
use File::Basename qw(basename);
use File::Spec;
use Types::Standard qw(Bool InstanceOf Int Maybe Str);

use AI::SaveTheModels::Catalog::Installed;
use AI::SaveTheModels::Config::Loader;
use AI::SaveTheModels::Config::Profiles;
use AI::SaveTheModels::Engine::Registry;
use AI::SaveTheModels::HTTP;
use AI::SaveTheModels::Integrity::Auditor;
use AI::SaveTheModels::Integrity::License;
use AI::SaveTheModels::Integrity::Manifest;
use AI::SaveTheModels::Platform qw(
  default_base_dir
  default_models_dir
  detect_gpu_sdks
  detect_jobs
  detect_os_info
  install_hints
  resolve_tool_with_source
  with_locks
);
use AI::SaveTheModels::Remover;
use AI::SaveTheModels::Security qw(
  atomic_write_raw
  file_size_nosymlink
  sanitize_print
);
use AI::SaveTheModels::Source::Registry;
use AI::SaveTheModels::Transfer::Pool;

has config_file => (
    is      => 'ro',
    isa     => Str,
    default => sub { 'ai_config.yaml' },
);

has base_dir => (
    is      => 'ro',
    isa     => Str,
    default => sub { default_base_dir() },
);

has models_dir => (
    is      => 'lazy',
    isa     => Str,
    builder => '_build_models_dir',
);

has timeout => (
    is      => 'ro',
    isa     => Int,
    default => sub { 120 },
);

has quiet => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
);

# Security invariant (SEC-03): Default-deny risky config-driven build flags,
# loader/wrapper env vars, URL pip specs, and external Generic binaries unless opted in.
has trust_config => (
    is      => 'ro',
    isa     => Bool,
    default => sub { 0 },
);

has schema => (
    is      => 'lazy',
    isa     => InstanceOf ['AI::SaveTheModels::Config::Schema'],
    builder => '_build_schema',
    clearer => 'clear_schema',
);

has http => (
    is      => 'lazy',
    isa     => InstanceOf ['AI::SaveTheModels::HTTP'],
    builder => '_build_http',
);

has sources => (
    is      => 'lazy',
    isa     => InstanceOf ['AI::SaveTheModels::Source::Registry'],
    builder => '_build_sources',
    clearer => 'clear_sources',
);

has engines => (
    is      => 'lazy',
    isa     => InstanceOf ['AI::SaveTheModels::Engine::Registry'],
    builder => '_build_engines',
);

has downloader => (
    is      => 'ro',
    isa     => Maybe [ sub { ref( $_[0] ) } ],
    default => sub { undef },
);

has installed_catalog => (
    is      => 'lazy',
    isa     => InstanceOf ['AI::SaveTheModels::Catalog::Installed'],
    builder => '_build_installed_catalog',
);

sub _build_models_dir ($self) {
    return default_models_dir( $self->base_dir );
}

sub _build_schema ($self) {
    return AI::SaveTheModels::Config::Loader->load_file( $self->config_file );
}

sub _build_http ($self) {
    my $t = $self->timeout;
    $t = 30 if $t > 60;
    return AI::SaveTheModels::HTTP->new( timeout => $t );
}

sub _build_sources ($self) {
    my $orig = eval { $self->schema->sources } // {};
    my %sc;
    for my $k ( keys %$orig ) {
        my $v = $orig->{$k};
        $sc{$k} = ref($v) eq 'HASH' ? {%$v} : $v;
    }
    # Security invariant (SEC-05): Anchor relative theaidb.cache_dir under user-owned
    # base_dir rather than untrusted CWD to prevent local cache poisoning.
    if (   ref( $sc{theaidb} ) eq 'HASH'
        && defined( $sc{theaidb}{cache_dir} )
        && length( $sc{theaidb}{cache_dir} )
        && !File::Spec->file_name_is_absolute( $sc{theaidb}{cache_dir} ) )
    {
        $sc{theaidb}{cache_dir} = File::Spec->catdir( $self->base_dir, $sc{theaidb}{cache_dir} );
    }
    return AI::SaveTheModels::Source::Registry->new(
        http           => $self->http,
        sources_config => \%sc,
    );
}

sub _build_engines ($self) {
    return AI::SaveTheModels::Engine::Registry->new(
        ( defined $self->downloader ? ( downloader => $self->downloader ) : () ),
    );
}

sub _build_installed_catalog ($self) {
    my $p = File::Spec->catfile( $self->base_dir, '.installed_catalog.json' );
    return AI::SaveTheModels::Catalog::Installed->new( catalog_path => $p );
}

sub base_lock_path ($self) {
    return File::Spec->catfile( $self->base_dir, '.stm.base.lock' );
}

sub models_lock_path ($self) {
    return File::Spec->catfile( $self->models_dir, '.stm.lock' );
}

sub _invalidate_config_caches ($self) {
    $self->clear_schema;
    $self->clear_sources;
    return;
}

sub init_config ( $self, %opts ) {
    my $profile = $opts{profile} // 'cpu-only';
    my $catalog = $opts{catalog} // 'default';
    my $out     = $opts{out}     // $self->config_file;
    my $yaml    = AI::SaveTheModels::Config::Profiles->render_init_config(
        profile => $profile,
        catalog => $catalog,
    );
    if ( !$opts{dry_run} ) {
        atomic_write_raw( $out, $yaml );
        if ( File::Spec->canonpath($out) eq File::Spec->canonpath( $self->config_file ) ) {
            $self->_invalidate_config_caches;
        }
    }
    return {
        profile => $profile,
        out     => $out,
        yaml    => $yaml,
    };
}

sub doctor ($self) {
    my $os    = detect_os_info();
    my $hints = install_hints($os);
    my $gpus  = detect_gpu_sdks();

    # Security invariant (SEC-04): Load optional CPAN/Alien modules via block eval
    # and require path instead of string eval.
    my %cpan_recommended;
    for my $m (qw(Term::ReadKey Cpanel::JSON::XS)) {
        ( my $f = "$m.pm" ) =~ s{::}{/}g;
        local $@;
        $cpan_recommended{$m} = eval { require $f; 1 } ? 1 : 0;
    }

    my %aliens;
    for my $m (qw(Alien::curl Alien::cmake3 Alien::gmake)) {
        ( my $f = "$m.pm" ) =~ s{::}{/}g;
        local $@;
        my $ok = eval { require $f; 1 } ? 1 : 0;
        $aliens{$m} = {
            installed => $ok,
            bin_dir   => ( $ok && $m->can('bin_dir') ) ? [ eval { $m->bin_dir } ] : [],
        };
    }

    my %tools;
    for my $t (qw(curl git cmake gmake make gcc g++ clang cargo python3 uv espeak-ng)) {
        $tools{$t} = resolve_tool_with_source($t);
    }

    return {
        perl_version     => "$^V",
        os               => $os,
        cpu_jobs         => detect_jobs(),
        cpan_recommended => \%cpan_recommended,
        aliens           => \%aliens,
        tools            => \%tools,
        gpu_sdks         => $gpus,
        install_hints    => $hints,
        downloader_mode  => ( $tools{curl}{path} ? 'curl' : 'http_tiny (pure-Perl fallback)' ),
    };
}

sub list_models ( $self, %opts ) {
    if ( $opts{installed} ) {
        my $cat = $self->installed_catalog->load;
        return [
            map {
                {
                    id     => $_,
                    type   => $cat->{$_}{type}   // 'unknown',
                    tier   => $cat->{$_}{tier}   // '',
                    engine => $cat->{$_}{engine} // '',
                    path   => $cat->{$_}{default} // '',
                }
            } sort keys %$cat
        ];
    }

    my $selected = $self->schema->select_models(
        tiers  => $opts{tiers},
        models => $opts{models},
    );
    return [
        map {
            {
                id     => $_->id,
                tier   => $_->tier,
                kind   => $_->kind,
                source => $_->source_display,
                engine => $_->effective_engine,
            }
        } @$selected
    ];
}

sub measure_size ( $self, %opts ) {
    my $selected = $self->schema->select_models(
        tiers  => $opts{tiers},
        models => $opts{models},
    );
    my ( @rows, @errors );
    my ( $grand_files, $grand_bytes ) = ( 0, 0 );

    for my $m (@$selected) {
        try {
            my $res = $self->sources->resolve_model(
                $m,
                models_dir => $self->models_dir,
                defaults   => $self->schema->defaults,
            );
            my $files = $res->{files};
            my $bytes = 0;
            my $unk   = 0;
            for my $f (@$files) {
                # Security invariant (SEC-16): Accept only ASCII non-negative integer sizes.
                if ( defined $f->{size} && !ref( $f->{size} ) && $f->{size} =~ /\A[0-9]+\z/ ) {
                    $bytes += $f->{size};
                }
                else {
                    $unk++;
                }
            }
            $grand_files += scalar(@$files);
            $grand_bytes += $bytes;
            push @rows, {
                id      => $m->id,
                tier    => $m->tier,
                kind    => $m->kind,
                files   => scalar(@$files),
                bytes   => $bytes,
                unknown => $unk,
            };
        }
        catch ($e) {
            chomp $e;
            push @errors, { id => $m->id, error => sanitize_print($e) };
        }
    }

    return {
        models      => \@rows,
        total_files => $grand_files,
        total_bytes => $grand_bytes,
        errors      => \@errors,
    };
}

sub build_engines ( $self, %opts ) {
    my $skip_build  = $opts{skip_build}  ? 1 : 0;
    my $skip_python = $opts{skip_python} ? 1 : 0;
    my $fail_fast   = $opts{fail_fast}   ? 1 : 0;
    my %want_ids    = map { $_ => 1 } grep { defined && length } @{ $opts{engine_ids} // [] };

    my @targets;
    for my $e ( @{ $self->schema->engines } ) {
        next if %want_ids && !$want_ids{ $e->id };
        my $is_py = ( $e->builder eq 'python_venv' );
        next if $is_py  && $skip_python;
        next if !$is_py && $skip_build;
        push @targets, $e;
    }

    return { ok => 1, built => [], failed_env => {} } unless @targets;

    return with_locks(
        [ $self->base_lock_path ],
        sub {
            my ( @built, %failed_env );
            for my $e (@targets) {
                try {
                    my $res = $self->engines->install_engine(
                        $e,
                        $self->base_dir,
                        resume           => ( $opts{resume}          ? 1 : 0 ),
                        jobs             => $opts{jobs},
                        retries          => $opts{retries},
                        archive_engines  => ( $opts{archive_engines} ? 1 : 0 ),
                        capture          => ( $opts{capture} // 0 ),
                        trust_config     => ( exists $opts{trust_config} ? $opts{trust_config} : $self->trust_config ) ? 1 : 0,
                        allow_unverified => ( $opts{allow_unverified} ? 1 : 0 ),
                    );
                    push @built, $res;
                }
                catch ($err) {
                    chomp $err;
                    $failed_env{ $e->id } = sanitize_print($err);
                    die "ERROR: Engine build failed (--fail-fast) for '" . $e->id . "': $err\n"
                      if $fail_fast;
                }
            }

            return {
                ok         => ( !%failed_env ) ? 1 : 0,
                built      => \@built,
                failed_env => \%failed_env,
            };
        }
    );
}

sub _catalog_type_for_model ($m) {
    my $k = $m->kind;
    return 'llm'       if $k eq 'hf_gguf';
    return 'sd_flux'   if $k eq 'sd_flux';
    return 'sd_single' if $k eq 'sd_single';
    return 'whisper'   if $k eq 'whisper';
    return 'strata'    if $m->effective_engine eq 'strata';
    return 'python'    if $k eq 'hf_snapshot';
    return 'generic';
}

sub pull ( $self, %opts ) {
    my $skip_build  = $opts{skip_build}  ? 1 : 0;
    my $skip_python = $opts{skip_python} ? 1 : 0;
    my $skip_models = $opts{skip_models} ? 1 : 0;
    my $fail_fast   = $opts{fail_fast}   ? 1 : 0;

    # Stage 1 & 2: Engine & Python provisioning (non-fatal by default unless --fail-fast)
    my $build_res = $self->build_engines(
        skip_build       => $skip_build,
        skip_python      => $skip_python,
        resume           => $opts{resume},
        jobs             => $opts{jobs},
        retries          => $opts{retries},
        archive_engines  => $opts{archive_engines},
        fail_fast        => $fail_fast,
        capture          => $opts{capture},
        trust_config     => ( exists $opts{trust_config} ? $opts{trust_config} : $self->trust_config ) ? 1 : 0,
        allow_unverified => ( exists $opts{verify} && !$opts{verify} ? 1 : 0 ),
    );
    my %failed_env = %{ $build_res->{failed_env} };

    my ( %failed_models, %new_installed );
    my $transfer_res = { ok => 1, succeeded => [], failed => [], interrupted => 0, exit_code => 0 };

    if ( !$skip_models ) {
        my $selected = $self->schema->select_models(
            tiers  => $opts{tiers},
            models => $opts{models},
        );
        my @queue;

        for my $m (@$selected) {
            try {
                my $res = $self->sources->resolve_model(
                    $m,
                    models_dir => $self->models_dir,
                    defaults   => $self->schema->defaults,
                );
                if ( @{ $res->{files} } ) {
                    push @queue, @{ $res->{files} };
                    $new_installed{ $m->id } = {
                        type    => _catalog_type_for_model($m),
                        dir     => $res->{model_dir},
                        default => $res->{default_file},
                        mmproj  => $res->{mmproj} // '',
                        flags   => $m->flags,
                        tier    => $m->tier,
                        engine  => $m->effective_engine,
                        %{ $res->{aux} // {} },
                    };
                }
            }
            catch ($e) {
                chomp $e;
                $failed_models{ $m->id } = "resolution failed: " . sanitize_print($e);
                die "ERROR: Model resolution failed (--fail-fast) for '" . $m->id . "': $e\n"
                  if $fail_fast;
            }
        }

        with_locks(
            [ $self->base_lock_path, $self->models_lock_path ],
            sub {
                if (@queue) {
                    my $pool = AI::SaveTheModels::Transfer::Pool->new(
                        models_dir   => $self->models_dir,
                        parallel     => $opts{parallel} // 1,
                        verify       => ( exists $opts{verify} ? $opts{verify} : 1 ),
                        retries      => $opts{retries}      // 5,
                        retry_passes => $opts{retry_passes} // 2,
                        retry_wait   => $opts{retry_wait}   // 30,
                        backoff_base => $opts{backoff_base} // 5,
                        timeout      => $opts{timeout}      // $self->timeout,
                        fail_fast    => $fail_fast,
                        quiet        => ( $opts{quiet} // $self->quiet ),
                        ( defined $opts{progress}   ? ( progress_enabled => $opts{progress} ) : () ),
                        ( defined $self->downloader ? ( downloader       => $self->downloader ) : () ),
                    );
                    $transfer_res = $pool->run( \@queue );

                    my %fail_by_model;
                    for my $f ( @{ $transfer_res->{failed} } ) {
                        my $mid = $f->{item}->model_id;
                        push @{ $fail_by_model{$mid} }, basename( $f->{item}->dest );
                    }
                    for my $mid ( keys %fail_by_model ) {
                        $failed_models{$mid} = 'failed file(s): ' . join( ', ', @{ $fail_by_model{$mid} } );
                        if ( my $inst = $new_installed{$mid} ) {
                            delete $new_installed{$mid}
                              if $inst->{type} eq 'python'
                              || $inst->{type} eq 'strata'
                              || grep { $inst->{$_} && !-f $inst->{$_} } qw(default vae clip_l t5xxl);
                        }
                    }
                }

                $self->installed_catalog->merge_and_save( \%new_installed );
            }
        );
    }

    my $exit_code =
        $transfer_res->{interrupted}          ? $transfer_res->{exit_code}
      : ( %failed_env || %failed_models )     ? 1
      :                                         0;

    return {
        ok            => ( $exit_code == 0 ) ? 1 : 0,
        exit_code     => $exit_code,
        built         => $build_res->{built},
        failed_env    => \%failed_env,
        failed_models => \%failed_models,
        transfer      => $transfer_res,
        installed     => \%new_installed,
    };
}

sub verify ( $self, %opts ) {
    my $auditor = AI::SaveTheModels::Integrity::Auditor->new(
        sources => ( $opts{offline} ? undef : $self->sources ),
    );

    if ( $opts{offline} ) {
        my $manifest = $opts{manifest}
          // File::Spec->catfile( $self->models_dir, 'manifest.json' );
        return $auditor->audit_offline(
            $self->models_dir,
            $manifest,
            ( defined $opts{public_key}  ? ( public_key  => $opts{public_key} )  : () ),
            ( defined $opts{sig_path}    ? ( sig_path    => $opts{sig_path} )    : () ),
            ( exists $opts{strict}       ? ( strict      => $opts{strict} )      : () ),
            ( exists $opts{allow_empty}  ? ( allow_empty => $opts{allow_empty} ) : () ),
        );
    }

    return $auditor->audit_online(
        $self->schema,
        models_dir => $self->models_dir,
        tiers      => $opts{tiers},
        models     => $opts{models},
        ( defined $opts{verify_sources} ? ( verify_sources => $opts{verify_sources} ) : () ),
    );
}

sub scan ( $self, %opts ) {
    my $source_name = $opts{source} // 'huggingface';
    my $src         = $self->sources->get($source_name);

    my $policy = AI::SaveTheModels::Integrity::License->with_overrides(
        permissive_only => ( exists $opts{permissive_only} ? $opts{permissive_only} : 1 ),
        licenses        => $opts{licenses},
        add_licenses    => $opts{add_licenses},
    );

    my ( $known_repos, $known_ids ) = ( {}, {} );
    if ( -f $self->config_file ) {
        my $sc = $self->schema;
        $known_repos = $sc->known_repos;
        $known_ids   = $sc->known_model_ids;
    }

    my $res = $src->discover(
        authors            => $opts{authors}  // [],
        searches           => $opts{searches} // [],
        filters            => $opts{filters}  // [],
        trending           => $opts{trending} ? 1 : 0,
        limit              => $opts{limit}    // 50,
        sort               => $opts{sort}     // 'lastModified',
        match              => $opts{match},
        exclude            => $opts{exclude},
        include_gated      => $opts{include_gated} ? 1 : 0,
        inspect_files      => $opts{inspect_files} ? 1 : 0,
        api_license_filter => $opts{api_license_filter} ? 1 : 0,
        tier               => $opts{tier} // 'sweetspot',
        kind               => $opts{kind} // 'auto',
        license_policy     => $policy,
        known_repos        => $known_repos,
        known_ids          => $known_ids,
    );

    my $snippet = AI::SaveTheModels::Config::Loader->format_candidate_entries( $res->{candidates} );
    $res->{yaml_snippet} = $snippet;

    if ( !$opts{dry_run} && @{ $res->{candidates} } ) {
        if ( defined $opts{out} && length $opts{out} ) {
            AI::SaveTheModels::Config::Loader->write_candidates( $opts{out}, $res->{candidates} );
            $res->{wrote_out} = $opts{out};
        }
        if ( $opts{append} ) {
            AI::SaveTheModels::Config::Loader->append_models(
                $self->config_file,
                $res->{candidates},
            );
            $res->{appended_to} = $self->config_file;
            $self->_invalidate_config_caches;
        }
    }

    return $res;
}

sub check_updates ( $self, %opts ) {
    my $selected = $self->schema->select_models(
        tiers  => $opts{tiers},
        models => $opts{models},
    );
    my ( @updates, @warnings );

    for my $m (@$selected) {
        next unless defined $m->repo && length $m->repo;
        my $resolved;
        try {
            $resolved = $self->sources->resolve_model(
                $m,
                models_dir => $self->models_dir,
                defaults   => $self->schema->defaults,
            );
        }
        catch ($e) {
            chomp $e;
            push @warnings, "Could not inspect " . $m->id . ": " . sanitize_print($e);
            next;
        }

        my @changed;
        for my $f ( @{ $resolved->{files} } ) {
            my $local_sz = file_size_nosymlink( $f->{dest} );
            if ( !defined $local_sz ) {
                push @changed, { rel_path => $f->{rel_path}, reason => 'not downloaded locally' };
            }
            elsif ( defined $f->{size}
                && !ref( $f->{size} )
                && $f->{size} =~ /\A[0-9]+\z/
                && $local_sz != $f->{size} )
            {
                push @changed, {
                    rel_path    => $f->{rel_path},
                    reason      => "size differs (local=$local_sz remote=$f->{size})",
                    local_size  => $local_sz,
                    remote_size => $f->{size},
                };
            }
        }

        if (@changed) {
            push @updates, {
                id      => $m->id,
                repo    => $m->repo,
                changes => \@changed,
            };
        }
    }

    return {
        updates  => \@updates,
        warnings => \@warnings,
    };
}

sub run_model ( $self, $model_id, %opts ) {
    my $model_spec = $self->schema->model_by_id($model_id)
      or die "ERROR: Unknown model '$model_id' in configuration.\n";

    my $cat   = $self->installed_catalog->load;
    my $entry = $cat->{$model_id};
    if ( !$entry ) {
        my $m_dir = File::Spec->catdir( $self->models_dir, $model_id );
        die "ERROR: Model '$model_id' is not installed in catalog or '$m_dir'.\n"
          unless -d $m_dir;
        $entry = {
            type    => _catalog_type_for_model($model_spec),
            dir     => $m_dir,
            default => $m_dir,
            flags   => $model_spec->flags,
            engine  => $model_spec->effective_engine,
        };
    }

    my $engine_id   = $entry->{engine} // $model_spec->effective_engine;
    my $engine_spec = $self->schema->engine_by_id($engine_id)
      // AI::SaveTheModels::Config::EngineSpec->new(
        id      => $engine_id,
        driver  => ( $engine_id eq 'llama.cpp' ? 'LlamaCpp' : $engine_id eq 'strata' ? 'Strata' : $engine_id eq 'whisper.cpp' ? 'WhisperCpp' : $engine_id eq 'stable-diffusion.cpp' ? 'StableDiffusionCpp' : $engine_id eq 'python-default' ? 'PythonVenv' : 'Generic' ),
        builder => 'none',
      );

    my $drv = $self->engines->get_engine( $engine_spec->driver );
    my $cmd = $drv->build_launch_cmd(
        $engine_spec,
        $model_spec,
        $entry,
        $self->base_dir,
        trust_config => ( exists $opts{trust_config} ? $opts{trust_config} : $self->trust_config ) ? 1 : 0,
        %opts,
    );

    return $cmd if ref($cmd) eq 'HASH';
    return $drv->launch( $cmd, dry_run => ( $opts{dry_run} ? 1 : 0 ) );
}

sub export_manifest ( $self, $out_path, %opts ) {
    return AI::SaveTheModels::Integrity::Manifest->export_dir(
        $self->models_dir,
        $out_path,
        %opts,
    );
}

sub export_launcher ( $self, $dest_path = undef, %opts ) {
    $dest_path //= File::Spec->catfile( $self->base_dir, 'run_model.pl' );

    return with_locks(
        [ $self->base_lock_path ],
        sub {
            my %bins;
            for my $pair (
                [ llama_bin   => 'llama.cpp',            'LlamaCpp',           'llama-server' ],
                [ sd_bin      => 'stable-diffusion.cpp', 'StableDiffusionCpp', 'sd-cli' ],
                [ whisper_bin => 'whisper.cpp',          'WhisperCpp',         'whisper-cli' ],
                [ strata_bin  => 'strata',               'Strata',             'strata-server' ],
                [ venv_py     => 'python-default',       'PythonVenv',         'python' ],
              )
            {
                my ( $key, $eid, $driver, $bin_name ) = @$pair;
                my $spec = eval { $self->schema->engine_by_id($eid) }
                  // AI::SaveTheModels::Config::EngineSpec->new( id => $eid, driver => $driver, builder => 'none' );
                my $resolved = $self->engines->get_engine($driver)->resolve_binary( $spec, $self->base_dir, $bin_name );
                $bins{$key} = $resolved if defined $resolved;
            }

            return $self->installed_catalog->export_standalone_launcher(
                $dest_path,
                %bins,
                %opts,
            );
        }
    );
}

sub _build_remover ($self) {
    my $sc = -f $self->config_file ? eval { $self->schema } : undef;
    return AI::SaveTheModels::Remover->new(
        base_dir    => $self->base_dir,
        models_dir  => $self->models_dir,
        config_file => $self->config_file,
        schema      => $sc,
    );
}

sub plan_remove ( $self, %opts ) {
    return $self->_build_remover->plan(%opts);
}

sub remove ( $self, %opts ) {
    my $remover = $self->_build_remover;
    my $plan    = $opts{plan} // $remover->plan(%opts);
    my $res     = $remover->execute($plan);
    if ( $res->{config_removed}{changed} ) {
        $self->_invalidate_config_caches;
    }
    return $res;
}

=encoding UTF-8

=head1 NAME

AI::SaveTheModels - Discover, archive, cryptographically verify, and run open-weight AI models locally

=head1 SYNOPSIS

    use v5.36;
    use AI::SaveTheModels;

    my $stm = AI::SaveTheModels->new(
        config_file => 'ai_config.yaml',
        base_dir    => "$ENV{HOME}/local-ai",
        models_dir  => '/mnt/storage/ai-models',
    );

    # Environment & toolchain diagnostics
    my $diag = $stm->doctor;

    # Initialize a v2 ai_config.yaml from a bundled hardware profile
    $stm->init_config( profile => 'volta-12gb', out => 'ai_config.yaml' );

    # Inspect catalog & measure exact remote byte sizes before pulling
    my $models = $stm->list_models( tiers => ['sweetspot', 'rag'] );
    my $sizes  = $stm->measure_size( tiers => ['sweetspot', 'rag'] );

    # Archive & SHA256-verify weights across 4 parallel workers (no compiler needed)
    my $pull = $stm->pull(
        models      => ['bge-m3'],
        skip_build  => 1,
        skip_python => 1,
        parallel    => 4,
    );

    # Export an Ed25519-signed manifest and verify offline (air-gapped)
    $stm->export_manifest(
        '/mnt/storage/ai-models/manifest.json',
        sign_key => 'archive-key.key.pem',
    );
    my $audit = $stm->verify(
        offline    => 1,
        manifest   => '/mnt/storage/ai-models/manifest.json',
        public_key => 'archive-key.pub.pem',
    );

    # Safely plan and prune non-default GGUF quantizations
    my $plan = $stm->plan_remove( models => ['bge-m3'], keep_default_quant => 1 );
    my $rm   = $stm->remove( plan => $plan );

=head1 DESCRIPTION

C<AI::SaveTheModels> (SaveTheModels v2) is a cross-platform Perl 5.36+ library
and unified L<stm> CLI for discovering permissively licensed open-weight AI
models, compiling or installing local inference engines, provisioning Python
virtual environments, downloading multi-terabyte model archives across a
resumable worker pool, cryptographically auditing weights online or air-gapped
offline, launching local inference without shell execution, and safely
reclaiming disk space across Linux, macOS, BSD, and Windows.

SaveTheModels was created so researchers, self-hosters, and builders can
preserve, verify, and execute mathematical model weights on hardware they own
and control: B<the freedom to compute is freedom of speech and freedom of
inquiry>.

=head2 Relationship to SaveTheModels CLI v1

C<AI::SaveTheModels> is the modular CPAN successor and companion to the
original standalone B<SaveTheModels CLI v1> repository
(L<https://github.com/chrisarg/SaveTheModels>), which provides two minimal
single-file scripts (C<setup_ai.pl> and C<scan_hf_models.pl>) requiring only
core Perl 5, C<YAML::Tiny>, and C<curl>. Version 2 maintains 100% backwards
compatibility with v1 C<ai_config.yaml> files, C<.verified_hashes.json>
ledgers, and C<.installed_catalog.json> catalogs while adding:

=over 4

=item *

A unified L<CLI::Osprey> command-line tool (L<stm>) and reusable L<Moo> API.

=item *

Multi-source model discovery and SHA256 cross-verification across Hugging Face
Hub and L<https://theaidb.org> (with L<CryptX> Ed25519 signed feed support).

=item *

Air-gapped offline integrity manifests (C<stm manifest export|verify|keygen>
and C<stm verify --offline>).

=item *

Ten bundled GPU/CPU hardware profiles (C<pascal-12gb>, C<volta-12gb>,
C<turing-16gb>, C<ampere-24gb>, C<ada-24gb>, C<blackwell-32gb>,
C<apple-silicon>, C<rocm>, C<vulkan>, C<cpu-only>).

=item *

Extensible engine drivers (C<LlamaCpp>, C<WhisperCpp>, C<StableDiffusionCpp>,
C<Strata>, C<PythonVenv>, declarative YAML C<Generic>) and builders (C<cmake>,
C<cargo>, C<make>, C<release_binary>, C<python_venv>, C<alien>,
C<system_tool>), plus pure-Perl C<HTTP::Tiny> download fallback when C<curl> is
unavailable.

=item *

Two-phase safe disk and config removal via L<AI::SaveTheModels::Remover>
(C<stm remove> / C<stm rm>).

=back

=head1 CONSTRUCTOR ATTRIBUTES

=over 4

=item C<config_file>

Path to the v1 or v2 YAML configuration file. Defaults to C<'ai_config.yaml'>.

=item C<base_dir>

Root installation directory for compiled engines, Python virtual environments,
offline engine archives (C<archives/>), C<.installed_catalog.json>, and
exported C<run_model.pl>. Defaults to C<$HOME/local-ai> on POSIX and
C<%USERPROFILE%\local-ai> on Windows.

=item C<models_dir>

Directory where downloaded model weights, C<.verified_hashes.json>, and
C<.stm.lock> reside. Defaults to C<< <base_dir>/models >>.

=item C<timeout>

Network stall/request timeout in seconds. Defaults to C<120> (API metadata
requests automatically clamp to C<30>s when C<< timeout > 60 >>).

=item C<quiet>

Boolean suppressing non-essential console progress output. Defaults to C<0>.

=item C<downloader>

Optional custom downloader instance consuming L<AI::SaveTheModels::Role::Downloader>
(useful for offline testing or custom transports). When omitted, workers prefer
resumable C<curl> and fall back automatically to pure-Perl streaming
L<HTTP::Tiny>.

=item C<schema>, C<http>, C<sources>, C<engines>, C<installed_catalog>

Lazily constructed collaborators (L<AI::SaveTheModels::Config::Schema>,
L<AI::SaveTheModels::HTTP>, L<AI::SaveTheModels::Source::Registry>,
L<AI::SaveTheModels::Engine::Registry>, and
L<AI::SaveTheModels::Catalog::Installed>). Call C<< $stm->clear_schema >> and
C<< $stm->clear_sources >> to reload after external C<ai_config.yaml> edits
(handled automatically by C<init_config>, C<scan(append =E<gt> 1)>, and
C<remove(from_config =E<gt> 1)>).

=back

=head1 METHODS

=head2 C<< $stm->doctor() >>

Probes the Perl runtime, recommended CPAN modules (C<Term::ReadKey>,
C<Cpanel::JSON::XS>), optional C<Alien::*> tool providers (C<Alien::curl>,
C<Alien::cmake3>, C<Alien::gmake>), host binaries (following strict
C<< explicit -> PATH -> Alien::* -> undef >> precedence), GPU toolkits
(CUDA, Vulkan, ROCm, Metal), and OS-specific package installation commands.
Returns a structured diagnostic hashref.

=head2 C<< $stm->init_config( %opts ) >>

Renders a v2 C<ai_config.yaml> combining a bundled hardware C<profile>
(default C<'cpu-only'>) with a bundled starter C<catalog> (default
C<'default'>). Writes atomically to C<out> (default C<< $stm->config_file >>)
unless C<< dry_run => 1 >> is passed. Returns
C<< { profile => $name, out => $path, yaml => $text } >>.

=head2 C<< $stm->list_models( %opts ) >>

Returns an arrayref of model summary hashrefs. By default lists configured
entries from C<ai_config.yaml> filtered by C<< tiers => \@tiers >> or
C<< models => \@ids >> (C<id>, C<tier>, C<kind>, C<source>, C<engine>). When
C<< installed => 1 >> is set, lists installed entries from
C<.installed_catalog.json> (C<id>, C<type>, C<tier>, C<engine>, C<path>).

=head2 C<< $stm->measure_size( %opts ) >>

Resolves remote file lists and byte sizes for selected C<tiers> or C<models>
without downloading weights. Returns:

    {
        models      => [ { id => ..., tier => ..., kind => ..., files => $n, bytes => $b, unknown => $u }, ... ],
        total_files => $grand_files,
        total_bytes => $grand_bytes,
        errors      => [ { id => ..., error => ... }, ... ],
    }

=head2 C<< $stm->build_engines( %opts ) >>

Acquires C<.stm.base.lock> and builds or installs configured engines matching
optional C<< engine_ids => \@ids >>. Accepts C<skip_build>, C<skip_python>,
C<resume>, C<jobs>, C<retries>, C<archive_engines>, C<fail_fast>, and
C<capture>. Returns C<< { ok => $bool, built => \@results, failed_env => \%err_by_id } >>.

=head2 C<< $stm->pull( %opts ) >>

Runs the full staged acquisition pipeline:

=over 4

=item 1.

Non-fatal native engine & Python venv provisioning via C<build_engines> (unless
C<skip_build> / C<skip_python> are set, or fatal when C<fail_fast> is true).

=item 2.

Remote file resolution across configured sources for C<tiers> / C<models>.

=item 3.

Parallel resumable weight download and non-blocking chunked (8 MiB/tick) SHA256
verification via L<AI::SaveTheModels::Transfer::Pool> under continuous
C<.stm.base.lock> and C<.stm.lock> locks, updating C<.verified_hashes.json> and
merging completed installations into C<.installed_catalog.json>.

=back

Accepts C<tiers>, C<models>, C<parallel>, C<jobs>, C<skip_build>,
C<skip_python>, C<skip_models>, C<resume>, C<verify>, C<progress>, C<retries>,
C<retry_passes>, C<retry_wait>, C<archive_engines>, C<fail_fast>, and C<quiet>.
Returns C<< { ok => $bool, exit_code => $rc, built => \@built, failed_env => \%fe, failed_models => \%fm, transfer => $pool_res, installed => \%new } >>.

=head2 C<< $stm->verify( %opts ) >>

Performs a deep uncached on-disk SHA256 integrity audit (intentionally
bypassing C<.verified_hashes.json>) via L<AI::SaveTheModels::Integrity::Auditor>:

=over 4

=item *

B<Online mode> (default): Audits selected C<tiers> / C<models> against live
remote digests from C<< verify_sources => ['huggingface', 'theaidb'] >>.

=item *

B<Air-gapped offline mode> (C<< offline => 1 >>): Audits C<< $stm->models_dir >>
against a local C<manifest> JSON file (default C<< <models_dir>/manifest.json >>)
and optionally verifies its detached C<.sig> Ed25519 signature against
C<public_key>.

=back

Returns C<< { ok => $bool, mode => 'online'|'offline', counts => { PASS => ..., FAIL => ..., MISSING => ..., NO_HASH => ... }, results => \@items } >>.

=head2 C<< $stm->export_manifest( $out_path, %opts ) >>

Walks C<< $stm->models_dir >> (permitting a symlinked root directory while
skipping any symlinks underneath it) and atomically writes an offline manifest
JSON to C<$out_path>. Pass C<< sign_key => $pem_or_path >> to also emit a
detached Ed25519 signature at C<"$out_path.sig">.

=head2 C<< $stm->scan( %opts ) >>

Queries C<< source => 'huggingface' | 'theaidb' >> to discover models absent
from C<ai_config.yaml>, filtering gated repositories and enforcing the 13-ID
permissive SPDX license allowlist by default. Accepts C<authors>, C<searches>,
C<filters>, C<trending>, C<limit>, C<sort>, C<match>, C<exclude>,
C<include_gated>, C<permissive_only>, C<licenses>, C<add_licenses>,
C<api_license_filter>, C<inspect_files>, C<tier>, C<kind>, C<dry_run>, C<out>,
and C<append> (comment-preserving YAML append under C<< <config>.lock >>).

=head2 C<< $stm->check_updates( %opts ) >>

Compares remote repository file trees for selected C<tiers> / C<models> against
local files on disk without hashing, returning
C<< { updates => \@diffs, warnings => \@warns } >>.

=head2 C<< $stm->run_model( $model_id, %opts ) >>

Resolves and launches an installed model via its configured engine driver
without invoking C</bin/sh> or C<cmd.exe>. Accepts C<quant>, C<host> (default
C<'127.0.0.1'>), C<port> (default C<8080>), C<cli>, C<server>, C<dry_run>, and
C<< extra_args => \@argv >>.

=head2 C<< $stm->export_launcher( $dest_path = undef, %opts ) >>

Acquires C<.stm.base.lock> and generates a standalone mode-C<0755> core-Perl
C<run_model.pl> script at C<$dest_path> (default C<< <base_dir>/run_model.pl >>)
wired to resolved engine binaries and C<.installed_catalog.json>.

=head2 C<< $stm->plan_remove( %opts ) >> and C<< $stm->remove( %opts ) >>

Two-phase safe removal API backed by L<AI::SaveTheModels::Remover>.
C<plan_remove> inspects targets without mutating disk or acquiring locks;
C<remove> accepts either C<< plan => $plan >> or the same selector options
(C<models>, C<tiers>, C<quant>, C<keep_default_quant>, C<parts>, C<orphans>,
C<engines>, C<build_only>, C<include_archives>, C<from_config>), deletes files
in C<ENOSPC>-safe order under canonical locks, prunes
C<.verified_hashes.json> and C<.installed_catalog.json>, optionally excises
entries from C<ai_config.yaml> preserving comments and CRLF/LF endings, and
invalidates cached schema state when config changes.

=head2 C<< $stm->base_lock_path() >> and C<< $stm->models_lock_path() >>

Return the canonical lockfile paths C<< <base_dir>/.stm.base.lock >> and
C<< <models_dir>/.stm.lock >>.

=head1 CONCURRENCY, LOCKING & CRASH SAFETY

Mutating operations acquire non-blocking C<O_NOFOLLOW> + C<FD_CLOEXEC>
C<flock()> advisory locks in sorted canonical path order via
C<AI::SaveTheModels::Platform::with_locks> across C<.stm.lock> (models &
ledger), C<.stm.base.lock> (engines & installed catalog), and
C<< <config>.lock >> (YAML append/remove). Locks are PID-reentrant within the
same process and are never unlinked on release.

Downloads stage into C<< <file>.part >> with two-round HTTP Range recovery,
verify SHA256 incrementally (8 MiB/tick) in the supervisor loop, close handles
prior to cross-platform C<atomic_replace>, and flush C<.verified_hashes.json>
periodically and on C<SIGINT>/C<SIGTERM>/C<SIGHUP>/C<SIGBREAK>.

=head1 SECURITY INVARIANTS

=over 4

=item *

B<Zero shell execution:> External commands execute exclusively via list-form
L<IPC::Run3>, L<Proc::Background>, or indirect-object C<exec>; Windows
C<.bat>/C<.cmd> shims are ignored.

=item *

B<HTTPS-only & scoped credentials:> Plain HTTP URLs and downgrade redirects are
rejected; C<HF_TOKEN> is restricted strictly to C<https://huggingface.co> via
mode-C<0600> temporary C<curl -K> files and stripped across cross-host
redirects.

=item *

B<Filesystem & symlink hardening:> Path traversal (C<..>), reserved engine IDs
(C<models>, C<archives>), and symlink targets/hops are refused.

=item *

B<Loopback server defaults:> Inference servers bind to C<127.0.0.1:8080> unless
overridden via validated C<HOST>/C<PORT> or C<--host>/C<--port>.

=back

=head1 SEE ALSO

=over 4

=item *

L<stm> — Unified CLI manual and complete subcommand reference.

=item *

L<AI::SaveTheModels::Remover>, L<AI::SaveTheModels::Transfer::Pool>,
L<AI::SaveTheModels::Integrity::Auditor>,
L<AI::SaveTheModels::Integrity::Manifest>,
L<AI::SaveTheModels::Source::HuggingFace>,
L<AI::SaveTheModels::Source::TheAIDB>.

=item *

SaveTheModels CLI v1 (minimal standalone core-Perl edition):
L<https://github.com/chrisarg/SaveTheModels> and the companion essay
I<"Printing the Weights">:
L<https://github.com/chrisarg/SaveTheModels/blob/main/docs/Article.md>.

=item *

Open-weight model registry integrated by C<Source::TheAIDB>:
L<https://theaidb.org>.

=back

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
L<http://www.apache.org/licenses/LICENSE-2.0>.

=cut

1;

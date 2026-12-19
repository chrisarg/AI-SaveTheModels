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
    my $sc = eval { $self->schema->sources } // {};
    return AI::SaveTheModels::Source::Registry->new(
        http           => $self->http,
        sources_config => $sc,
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

    my %cpan_recommended;
    for my $m (qw(Term::ReadKey Cpanel::JSON::XS)) {
        local $@;
        $cpan_recommended{$m} = eval "require $m; 1" ? 1 : 0;
    }

    my %aliens;
    for my $m (qw(Alien::curl Alien::cmake3 Alien::gmake)) {
        local $@;
        my $ok = eval "require $m; 1" ? 1 : 0;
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
                if ( defined $f->{size} ) {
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
                        resume          => ( $opts{resume}          ? 1 : 0 ),
                        jobs            => $opts{jobs},
                        retries         => $opts{retries},
                        archive_engines => ( $opts{archive_engines} ? 1 : 0 ),
                        capture         => ( $opts{capture} // 0 ),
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
        skip_build      => $skip_build,
        skip_python     => $skip_python,
        resume          => $opts{resume},
        jobs            => $opts{jobs},
        retries         => $opts{retries},
        archive_engines => $opts{archive_engines},
        fail_fast       => $fail_fast,
        capture         => $opts{capture},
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
            ( defined $opts{public_key} ? ( public_key => $opts{public_key} ) : () ),
            ( defined $opts{sig_path}   ? ( sig_path   => $opts{sig_path} )   : () ),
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
            elsif ( defined $f->{size} && $local_sz != $f->{size} ) {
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

    my $diag = $stm->doctor;
    my $list = $stm->list_models( tiers => ['sweetspot'] );
    my $pull = $stm->pull( models => ['bge-m3'], skip_build => 1, skip_python => 1 );
    my $rep  = $stm->verify( offline => 1, manifest => '/mnt/storage/ai-models/manifest.json' );

=head1 DESCRIPTION

C<AI::SaveTheModels> (SaveTheModels v2) provides both a unified C<stm>
command-line interface and a clean programmatic Perl API for discovering open
weights (Hugging Face and C<theaidb.org>), compiling and archiving inference
engines (C<llama.cpp>, C<whisper.cpp>, C<stable-diffusion.cpp>, C<Strata>,
Python venvs, C<Alien::*> adapters, and declarative YAML generic engines),
downloading weights across a resumable C<Proc::Background> worker pool, and
cryptographically auditing archives online or offline with C<CryptX> Ed25519
signatures.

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

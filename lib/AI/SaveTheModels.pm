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
    default => sub {'ai_config.yaml'},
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
    default => sub {120},
);

has quiet => (
    is      => 'ro',
    isa     => Bool,
    default => sub {0},
);

# Security invariant (SEC-03): Default-deny risky config-driven build flags,
# loader/wrapper env vars, URL pip specs, and external Generic binaries unless opted in.
has trust_config => (
    is      => 'ro',
    isa     => Bool,
    default => sub {0},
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
    default => sub {undef},
);

has installed_catalog => (
    is      => 'lazy',
    isa     => InstanceOf ['AI::SaveTheModels::Catalog::Installed'],
    builder => '_build_installed_catalog',
);

=for architecture
Facade orchestrating configuration loading, source registries, engine drivers,
transfer pooling, cryptographic verification, and two-phase removal. Heavy
collaborators (`schema`, `http`, `sources`, `engines`, `installed_catalog`)
are built lazily so lightweight calls such as `doctor` or `init_config` never
require an existing `ai_config.yaml` or network access. Any mutating operation
that rewrites `config_file` calls `_invalidate_config_caches` to clear both
`schema` and `sources` together, preventing stale `theaidb.cache_dir` or
catalog state from leaking across subsequent operations on the same object.
`trust_config` defaults to 0 (default-deny) and propagates into both engine
builds (`build_engines`/`pull`) and runtime command construction (`run_model`).

=cut

=for concurrency
Mutating operations acquire non-blocking advisory `flock()` locks in sorted
canonical path order via `AI::SaveTheModels::Platform::with_locks`:
`.stm.base.lock` guards engine builds, `archives/`, `.installed_catalog.json`,
and `run_model.pl`, while `.stm.lock` guards weight transfers, `.part` files,
and `.verified_hashes.json`. Locks are PID-reentrant within a single process
so nested calls (`pull` -> `Transfer::Pool::run`, `remove` ->
`Config::Loader::remove_entries`) cannot self-deadlock. During `pull`, engine
and Python build failures are non-fatal by default (recorded in `failed_env`
with final exit status `1`) so archival weight downloads continue unless
`fail_fast` is explicitly requested.

=cut

# Trivial lazy attribute builders and canonical lock-path accessors.
sub _build_models_dir ($self) {
    return default_models_dir( $self->base_dir );
}

sub _build_schema ($self) {
    return AI::SaveTheModels::Config::Loader->load_file( $self->config_file );
}

# DEFENSIVE: Clamp API metadata HTTP timeouts to 30s when global timeout > 60s
# so stalled registry queries fail promptly while long downloads keep full timeout.
sub _build_http ($self) {
    my $t = $self->timeout;
    $t = 30 if $t > 60;
    return AI::SaveTheModels::HTTP->new( timeout => $t );
}

#-----------------------------------------------------------------------------
# Purpose : Construct the Source::Registry with defensive shallow copies of
#           configured source hashes and anchored relative cache directories.
# Args    : $self - AI::SaveTheModels instance.
# Returns : AI::SaveTheModels::Source::Registry instance.
# Throws  : None (schema loading failures are caught and fall back to {}).
#-----------------------------------------------------------------------------
sub _build_sources ($self) {
    my $orig = eval { $self->schema->sources } // {};
    my %sc;
    # Shallow-copy nested source hashes so cache_dir anchoring never mutates schema state.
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
        ( defined $self->downloader ? ( downloader => $self->downloader ) : () ), );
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

#-----------------------------------------------------------------------------
# Purpose : Render a v2 ai_config.yaml from a bundled hardware profile and
#           starter catalog, optionally writing it atomically to disk.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Optional named arguments:
#                   profile => Profile name (default 'cpu-only')
#                   catalog => Starter catalog name (default 'default')
#                   out     => Output path (default $self->config_file)
#                   dry_run => Bool; skip writing to disk when true
# Returns : HashRef { profile => Str, out => Str, yaml => Str }.
# Throws  : Dies on unknown profile/catalog or atomic file write failure.
#-----------------------------------------------------------------------------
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

#-----------------------------------------------------------------------------
# Purpose : Probe Perl runtime, optional CPAN/Alien providers, host binaries,
#           GPU SDKs, and OS package installation hints for diagnostics.
# Args    : $self - AI::SaveTheModels instance.
# Returns : HashRef containing perl_version, os, cpu_jobs, cpan_recommended,
#           aliens, tools, gpu_sdks, install_hints, and downloader_mode.
# Throws  : None (optional module probes are isolated inside block eval).
#-----------------------------------------------------------------------------
sub doctor ($self) {
    # Phase 1: Detect host OS metadata, install hints, and GPU toolkits.
    my $os    = detect_os_info();
    my $hints = install_hints($os);
    my $gpus  = detect_gpu_sdks();

    # Phase 2: Probe recommended CPAN speedup modules without string eval.
    # Security invariant (SEC-04): Load optional CPAN/Alien modules via block eval
    # and require path instead of string eval.
    my %cpan_recommended;
    for my $m (qw(Term::ReadKey Cpanel::JSON::XS)) {
        ( my $f = "$m.pm" ) =~ s{::}{/}g;
        local $@;    # Prevent probe errors from clobbering caller's $@
        $cpan_recommended{$m} = eval { require $f; 1 } ? 1 : 0;
    }

    # Phase 3: Probe soft Alien::* tool providers and inspect bin_dir().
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

    # Phase 4: Resolve external toolchain binaries in PATH -> Alien::* order.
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

#-----------------------------------------------------------------------------
# Purpose : Return summary records for either configured catalog models or
#           locally installed models in .installed_catalog.json.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Optional named arguments:
#                   installed => Bool; list .installed_catalog.json entries
#                   tiers     => ArrayRef[Str] filter for configured models
#                   models    => ArrayRef[Str] filter for configured models
# Returns : ArrayRef of summary HashRefs (id/tier/kind/source/engine or
#           id/type/tier/engine/path when installed => 1).
# Throws  : Dies on invalid config or catalog decode failure.
#-----------------------------------------------------------------------------
sub list_models ( $self, %opts ) {
    if ( $opts{installed} ) {
        my $cat = $self->installed_catalog->load;
        return [
            map {
                {   id     => $_,
                    type   => $cat->{$_}{type}    // 'unknown',
                    tier   => $cat->{$_}{tier}    // '',
                    engine => $cat->{$_}{engine}  // '',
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
            {   id     => $_->id,
                tier   => $_->tier,
                kind   => $_->kind,
                source => $_->source_display,
                engine => $_->effective_engine,
            }
        } @$selected
    ];
}

#-----------------------------------------------------------------------------
# Purpose : Resolve remote file lists and aggregate exact byte counts for
#           selected models without downloading weight payloads.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Optional named arguments:
#                   tiers  => ArrayRef[Str]
#                   models => ArrayRef[Str]
# Returns : HashRef { models => ArrayRef, total_files => Int,
#           total_bytes => Int, errors => ArrayRef }.
# Throws  : Dies on invalid config selection; per-model resolution failures
#           are captured and sanitized in the returned errors arrayref.
#-----------------------------------------------------------------------------
sub measure_size ( $self, %opts ) {
    my $selected = $self->schema->select_models(
        tiers  => $opts{tiers},
        models => $opts{models},
    );
    my ( @rows,        @errors );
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
            push @rows,
              { id      => $m->id,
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

#-----------------------------------------------------------------------------
# Purpose : Build or install selected configured engines and Python venvs
#           under the canonical .stm.base.lock advisory lock.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Optional named arguments:
#                   engine_ids       => ArrayRef[Str] subset filter
#                   skip_build       => Bool; skip non-python engines
#                   skip_python      => Bool; skip python_venv engines
#                   resume           => Bool; honor completion stamps
#                   jobs             => Int parallel build jobs
#                   retries          => Int retry count
#                   archive_engines  => Bool; persist source/release archives
#                   capture          => Bool; capture build subprocess output
#                   trust_config     => Bool (default $self->trust_config)
#                   allow_unverified => Bool; override release_binary sha256
#                   fail_fast        => Bool; die on first engine failure
# Returns : HashRef { ok => Bool, built => ArrayRef, failed_env => HashRef }.
# Throws  : Dies on lock contention/failure, or on first build error when
#           fail_fast => 1.
#-----------------------------------------------------------------------------
sub build_engines ( $self, %opts ) {
    my $skip_build  = $opts{skip_build}  ? 1 : 0;
    my $skip_python = $opts{skip_python} ? 1 : 0;
    my $fail_fast   = $opts{fail_fast}   ? 1 : 0;
    my %want_ids    = map { $_ => 1 } grep { defined && length } @{ $opts{engine_ids} // [] };

    # Phase 1: Filter configured engines by explicit ID list and skip flags.
    my @targets;
    for my $e ( @{ $self->schema->engines } ) {
        next if %want_ids && !$want_ids{ $e->id };
        my $is_py = ( $e->builder eq 'python_venv' );
        next if $is_py  && $skip_python;
        next if !$is_py && $skip_build;
        push @targets, $e;
    }

    return { ok => 1, built => [], failed_env => {} } unless @targets;

    # Phase 2: Acquire .stm.base.lock and execute each target engine builder.
    return with_locks(
        [ $self->base_lock_path ],
        sub {
            my ( @built, %failed_env );
            for my $e (@targets) {
                try {
                    my $res = $self->engines->install_engine(
                        $e,
                        $self->base_dir,
                        resume          => ( $opts{resume} ? 1 : 0 ),
                        jobs            => $opts{jobs},
                        retries         => $opts{retries},
                        archive_engines => ( $opts{archive_engines} ? 1 : 0 ),
                        capture         => ( $opts{capture} // 0 ),
                        trust_config    => (
                            exists $opts{trust_config} ? $opts{trust_config} : $self->trust_config
                        ) ? 1 : 0,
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

# Map a ModelSpec kind/engine pair to its .installed_catalog.json type tag.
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

#-----------------------------------------------------------------------------
# Purpose : Execute the staged acquisition pipeline: engine/venv builds,
#           remote model resolution, parallel resumable transfer with SHA256
#           verification, and .installed_catalog.json merge.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Optional named arguments:
#                   tiers, models, parallel, jobs, skip_build, skip_python,
#                   skip_models, resume, verify, progress, retries,
#                   retry_passes, retry_wait, backoff_base, timeout,
#                   archive_engines, fail_fast, quiet, capture, trust_config.
# Returns : HashRef { ok => Bool, exit_code => Int, built => ArrayRef,
#           failed_env => HashRef, failed_models => HashRef,
#           transfer => HashRef, installed => HashRef }.
# Throws  : Dies on lock failure, or on first error when fail_fast => 1.
#-----------------------------------------------------------------------------
sub pull ( $self, %opts ) {
    my $skip_build  = $opts{skip_build}  ? 1 : 0;
    my $skip_python = $opts{skip_python} ? 1 : 0;
    my $skip_models = $opts{skip_models} ? 1 : 0;
    my $fail_fast   = $opts{fail_fast}   ? 1 : 0;

    # Phase 1: Engine & Python provisioning (non-fatal by default unless --fail-fast).
    my $build_res = $self->build_engines(
        skip_build      => $skip_build,
        skip_python     => $skip_python,
        resume          => $opts{resume},
        jobs            => $opts{jobs},
        retries         => $opts{retries},
        archive_engines => $opts{archive_engines},
        fail_fast       => $fail_fast,
        capture         => $opts{capture},
        trust_config => ( exists $opts{trust_config} ? $opts{trust_config} : $self->trust_config )
        ? 1
        : 0,
        allow_unverified => ( exists $opts{verify} && !$opts{verify} ? 1 : 0 )
        ,    # Explicit verify => 0 allows unverified release_binary
    );
    my %failed_env = %{ $build_res->{failed_env} };

    my ( %failed_models, %new_installed );
    my $transfer_res = { ok => 1, succeeded => [], failed => [], interrupted => 0, exit_code => 0 };

    # Phase 2: Resolve selected models and enqueue download files.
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

        # Phase 3: Run Transfer::Pool and update .installed_catalog.json under locks.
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
                        ( defined $opts{progress} ? ( progress_enabled => $opts{progress} ) : () ),
                        ( defined $self->downloader ? ( downloader => $self->downloader )   : () ),
                    );
                    $transfer_res = $pool->run( \@queue );

                    my %fail_by_model;
                    for my $f ( @{ $transfer_res->{failed} } ) {
                        my $mid = $f->{item}->model_id;
                        push @{ $fail_by_model{$mid} }, basename( $f->{item}->dest );
                    }
                    # DEFENSIVE: Drop incomplete python/strata snapshots and models
                    # missing required primary/auxiliary weights from .installed_catalog.json
                    # so `stm run` never treats a partial install as ready.
                    for my $mid ( keys %fail_by_model ) {
                        $failed_models{$mid}
                          = 'failed file(s): ' . join( ', ', @{ $fail_by_model{$mid} } );
                        if ( my $inst = $new_installed{$mid} ) {
                            delete $new_installed{$mid}
                              if $inst->{type} eq 'python'
                              || $inst->{type} eq 'strata'
                              || grep { $inst->{$_} && !-f $inst->{$_} }
                              qw(default vae clip_l t5xxl);
                        }
                    }
                }

                $self->installed_catalog->merge_and_save( \%new_installed );
            }
        );
    }

    # Phase 4: Compute aggregate exit code honoring signal interrupts first.
    my $exit_code
      = $transfer_res->{interrupted}      ? $transfer_res->{exit_code}
      : ( %failed_env || %failed_models ) ? 1
      :                                     0;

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

#-----------------------------------------------------------------------------
# Purpose : Perform a deep uncached SHA256 integrity audit either online
#           against remote sources or air-gapped offline against a manifest.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Optional named arguments:
#                   offline        => Bool; use local manifest (no network)
#                   manifest       => Str path (default <models_dir>/manifest.json)
#                   public_key     => Str Ed25519 key path/material
#                   sig_path       => Str explicit detached .sig path
#                   strict         => Bool; fail on unlisted files in offline mode
#                   allow_empty    => Bool; allow zero-entry offline manifest
#                   tiers, models  => ArrayRef[Str] filters for online mode
#                   verify_sources => ArrayRef[Str] online verification sources
# Returns : Auditor result HashRef (ok, mode, counts, results, warnings, ...).
# Throws  : Dies on invalid/symlink manifest or signature verification failure.
#-----------------------------------------------------------------------------
sub verify ( $self, %opts ) {
    my $auditor = AI::SaveTheModels::Integrity::Auditor->new(
        sources => ( $opts{offline} ? undef : $self->sources ), );

    if ( $opts{offline} ) {
        my $manifest = $opts{manifest} // File::Spec->catfile( $self->models_dir, 'manifest.json' );
        return $auditor->audit_offline(
            $self->models_dir,
            $manifest,
            ( defined $opts{public_key} ? ( public_key  => $opts{public_key} )  : () ),
            ( defined $opts{sig_path}   ? ( sig_path    => $opts{sig_path} )    : () ),
            ( exists $opts{strict}      ? ( strict      => $opts{strict} )      : () ),
            ( exists $opts{allow_empty} ? ( allow_empty => $opts{allow_empty} ) : () ),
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

#-----------------------------------------------------------------------------
# Purpose : Query a configured source registry for new permissively licensed
#           models, format YAML snippets, and optionally write or append them.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Optional named arguments:
#                   source, authors, searches, filters, trending, limit, sort,
#                   match, exclude, include_gated, inspect_files,
#                   api_license_filter, tier, kind, permissive_only, licenses,
#                   add_licenses, dry_run, out, append.
# Returns : Discovery result HashRef including candidates, yaml_snippet, and
#           optional wrote_out / appended_to paths.
# Throws  : Dies on unknown source, HTTP/API failure, invalid regex, or YAML
#           write/append failure.
#-----------------------------------------------------------------------------
sub scan ( $self, %opts ) {
    # Phase 1: Select source plugin and build effective SPDX license policy.
    my $source_name = $opts{source} // 'huggingface';
    my $src         = $self->sources->get($source_name);

    my $policy = AI::SaveTheModels::Integrity::License->with_overrides(
        permissive_only => ( exists $opts{permissive_only} ? $opts{permissive_only} : 1 ),
        licenses        => $opts{licenses},
        add_licenses    => $opts{add_licenses},
    );

    # Phase 2: Load known repos/IDs when config_file exists to deduplicate hits.
    my ( $known_repos, $known_ids ) = ( {}, {} );
    if ( -f $self->config_file ) {
        my $sc = $self->schema;
        $known_repos = $sc->known_repos;
        $known_ids   = $sc->known_model_ids;
    }

    # Phase 3: Execute discovery query and render candidate YAML snippet.
    my $res = $src->discover(
        authors            => $opts{authors}  // [],
        searches           => $opts{searches} // [],
        filters            => $opts{filters}  // [],
        trending           => $opts{trending} ? 1 : 0,
        limit              => $opts{limit} // 50,
        sort               => $opts{sort}  // 'lastModified',
        match              => $opts{match},
        exclude            => $opts{exclude},
        include_gated      => $opts{include_gated}      ? 1 : 0,
        inspect_files      => $opts{inspect_files}      ? 1 : 0,
        api_license_filter => $opts{api_license_filter} ? 1 : 0,
        tier               => $opts{tier} // 'sweetspot',
        kind               => $opts{kind} // 'auto',
        license_policy     => $policy,
        known_repos        => $known_repos,
        known_ids          => $known_ids,
    );

    my $snippet = AI::SaveTheModels::Config::Loader->format_candidate_entries( $res->{candidates} );
    $res->{yaml_snippet} = $snippet;

    # Phase 4: Persist candidates to standalone file and/or append to config.
    if ( !$opts{dry_run} && @{ $res->{candidates} } ) {
        if ( defined $opts{out} && length $opts{out} ) {
            AI::SaveTheModels::Config::Loader->write_candidates( $opts{out}, $res->{candidates} );
            $res->{wrote_out} = $opts{out};
        }
        if ( $opts{append} ) {
            AI::SaveTheModels::Config::Loader->append_models( $self->config_file,
                $res->{candidates}, );
            $res->{appended_to} = $self->config_file;
            $self->_invalidate_config_caches;
        }
    }

    return $res;
}

#-----------------------------------------------------------------------------
# Purpose : Diff remote repository file trees against local on-disk files
#           without hashing to report missing or size-changed model payloads.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Optional named arguments:
#                   tiers  => ArrayRef[Str]
#                   models => ArrayRef[Str]
# Returns : HashRef { updates => ArrayRef, warnings => ArrayRef }.
# Throws  : Dies on invalid config; per-model query failures are sanitized and
#           collected in warnings.
#-----------------------------------------------------------------------------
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

        # Compare each resolved remote file against its non-symlink local size.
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
                push @changed,
                  { rel_path    => $f->{rel_path},
                    reason      => "size differs (local=$local_sz remote=$f->{size})",
                    local_size  => $local_sz,
                    remote_size => $f->{size},
                  };
            }
        }

        if (@changed) {
            push @updates,
              { id      => $m->id,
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

#-----------------------------------------------------------------------------
# Purpose : Resolve an installed model and its configured engine driver, build
#           a shell-free argv vector, and execute (or dry-run) the engine.
# Args    : $self     - AI::SaveTheModels instance.
#           $model_id - Configured model ID string.
#           %opts     - Optional named arguments forwarded to build_launch_cmd
#                       (quant, host, port, cli, server, extra_args,
#                       trust_config) plus dry_run => Bool.
# Returns : Info HashRef for informational drivers (e.g. PythonVenv), or the
#           return value of $drv->launch(...).
# Throws  : Dies if model is unknown/uninstalled, binary resolution fails,
#           trust_config blocks an external Generic binary, or flags are unsafe.
#-----------------------------------------------------------------------------
sub run_model ( $self, $model_id, %opts ) {
    # Phase 1: Look up ModelSpec and installed catalog (or on-disk fallback).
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

    # Phase 2: Resolve engine spec (synthesizing built-in defaults if omitted).
    my $engine_id   = $entry->{engine} // $model_spec->effective_engine;
    my $engine_spec = $self->schema->engine_by_id($engine_id)
      // AI::SaveTheModels::Config::EngineSpec->new(
        id     => $engine_id,
        driver => (
              $engine_id eq 'llama.cpp'            ? 'LlamaCpp'
            : $engine_id eq 'strata'               ? 'Strata'
            : $engine_id eq 'whisper.cpp'          ? 'WhisperCpp'
            : $engine_id eq 'stable-diffusion.cpp' ? 'StableDiffusionCpp'
            : $engine_id eq 'python-default'       ? 'PythonVenv'
            :                                        'Generic'
        ),
        builder => 'none',
      );

    # Phase 3: Build shell-free command vector and launch (or return info hash).
    my $drv = $self->engines->get_engine( $engine_spec->driver );
    my $cmd = $drv->build_launch_cmd(
        $engine_spec,
        $model_spec,
        $entry,
        $self->base_dir,
        trust_config => ( exists $opts{trust_config} ? $opts{trust_config} : $self->trust_config )
        ? 1
        : 0,
        %opts,
    );

    return $cmd if ref($cmd) eq 'HASH';
    return $drv->launch( $cmd, dry_run => ( $opts{dry_run} ? 1 : 0 ) );
}

#-----------------------------------------------------------------------------
# Purpose : Walk models_dir and atomically export an offline SHA256 manifest
#           JSON (with optional detached Ed25519 signature).
# Args    : $self     - AI::SaveTheModels instance.
#           $out_path - Destination manifest JSON path.
#           %opts     - Optional arguments forwarded to Manifest->export_dir
#                       (e.g. sign_key => $pem_or_path).
# Returns : Export metadata HashRef returned by Integrity::Manifest->export_dir.
# Throws  : Dies on unreadable models_dir, signing failure, or write error.
#-----------------------------------------------------------------------------
sub export_manifest ( $self, $out_path, %opts ) {
    return AI::SaveTheModels::Integrity::Manifest->export_dir( $self->models_dir, $out_path,
        %opts, );
}

#-----------------------------------------------------------------------------
# Purpose : Generate a standalone mode-0755 core-Perl run_model.pl launcher
#           under .stm.base.lock wired to resolved engine binaries.
# Args    : $self      - AI::SaveTheModels instance.
#           $dest_path - Output path (default <base_dir>/run_model.pl).
#           %opts      - Optional arguments forwarded to
#                        Catalog::Installed->export_standalone_launcher.
# Returns : Export result from export_standalone_launcher.
# Throws  : Dies on lock failure or atomic write error.
#-----------------------------------------------------------------------------
sub export_launcher ( $self, $dest_path = undef, %opts ) {
    $dest_path //= File::Spec->catfile( $self->base_dir, 'run_model.pl' );

    return with_locks(
        [ $self->base_lock_path ],
        sub {
            # Resolve each standard engine binary without failing if optional engines are absent.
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
                my $spec
                  = eval { $self->schema->engine_by_id($eid) }
                  // AI::SaveTheModels::Config::EngineSpec->new(
                    id      => $eid,
                    driver  => $driver,
                    builder => 'none'
                  );
                my $resolved = $self->engines->get_engine($driver)
                  ->resolve_binary( $spec, $self->base_dir, $bin_name );
                $bins{$key} = $resolved if defined $resolved;
            }

            return $self->installed_catalog->export_standalone_launcher( $dest_path, %bins,
                %opts, );
        }
    );
}

# Build a Remover collaborator bound to the current dirs and optional schema.
sub _build_remover ($self) {
    my $sc = -f $self->config_file ? eval { $self->schema } : undef;
    return AI::SaveTheModels::Remover->new(
        base_dir    => $self->base_dir,
        models_dir  => $self->models_dir,
        config_file => $self->config_file,
        schema      => $sc,
    );
}

#-----------------------------------------------------------------------------
# Purpose : Build a read-only two-phase removal plan without mutating disk or
#           acquiring locks.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Removal selector options forwarded to Remover->plan.
# Returns : Removal plan HashRef.
# Throws  : Dies on invalid selector combinations or containment violations.
#-----------------------------------------------------------------------------
sub plan_remove ( $self, %opts ) {
    return $self->_build_remover->plan(%opts);
}

#-----------------------------------------------------------------------------
# Purpose : Plan (if no plan is supplied) and execute a safe two-phase removal,
#           invalidating cached schema/sources when ai_config.yaml changes.
# Args    : $self - AI::SaveTheModels instance.
#           %opts - Either plan => $plan_hashref or Remover->plan selectors.
# Returns : Execution summary HashRef returned by Remover->execute.
# Throws  : Dies on invalid selectors, lock failure, or containment errors.
#-----------------------------------------------------------------------------
sub remove ( $self, %opts ) {
    my $remover = $self->_build_remover;
    my $plan    = $opts{plan} // $remover->plan(%opts);
    my $res     = $remover->execute($plan);
    if ( $res->{config_removed}{changed} ) {
        $self->_invalidate_config_caches;
    }
    return $res;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels - Discover, archive, cryptographically verify, and run open-weight AI models locally

=head1 VERSION

This documentation refers to C<AI::SaveTheModels> distributed as part of the
SaveTheModels v2 distribution.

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

=head1 ATTRIBUTES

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
C<.stm.lock> reside. Defaults to C<< E<lt>base_dirE<gt>/models >>.

=item C<timeout>

Network stall/request timeout in seconds. Defaults to C<120> (API metadata
requests automatically clamp to C<30>s when C<< timeout > 60 >>).

=item C<quiet>

Boolean suppressing non-essential console progress output. Defaults to C<0>.

=item C<trust_config>

Boolean defaulting to C<0> (default-deny guardrail, C<SEC-03>). When false,
sensitive C<engines[].env> overrides, unsafe CMake/Cargo/Make flags,
non-standard URL/VCS/local-path pip specs, and C<system_tool> / path-qualified
/ out-of-tree C<Generic> binaries are refused. Set C<< trust_config => 1 >>
(or pass global C<--trust-config> on L<stm>) only for trusted
C<ai_config.yaml> files.

=item C<downloader>

Optional custom downloader instance consuming L<AI::SaveTheModels::Role::Downloader>
(useful for offline testing or custom transports). When omitted, workers prefer
resumable C<curl> and fall back automatically to pure-Perl streaming
L<HTTP::Tiny>.

=item C<schema>, C<http>, C<sources>, C<engines>, C<installed_catalog>

Lazily constructed collaborators (L<AI::SaveTheModels::Config::Schema>,
L<AI::SaveTheModels::HTTP>, L<AI::SaveTheModels::Source::Registry>,
L<AI::SaveTheModels::Engine::Registry>, and
L<AI::SaveTheModels::Catalog::Installed>). Relative C<sources.theaidb.cache_dir>
values are anchored under C<base_dir> when constructing C<sources> (C<SEC-05>).
Call C<< $stm->clear_schema >> and C<< $stm->clear_sources >> to reload after
external C<ai_config.yaml> edits (handled automatically by C<init_config>,
C<< scan(append => 1) >>, and C<< remove(from_config => 1) >>).

=back

=head1 SUBROUTINES/METHODS

=head2 C<< $stm->doctor() >>

Probes the Perl runtime, recommended CPAN modules (C<Term::ReadKey>,
C<Cpanel::JSON::XS>), optional C<Alien::*> tool providers (C<Alien::curl>,
C<Alien::cmake3>, C<Alien::gmake>) loaded via block C<eval> and C<require>
path (never string C<eval>, C<SEC-04>), host binaries (following strict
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
without downloading weights. Only ASCII non-negative integer sizes
(C<\A[0-9]+\z>) are summed into C<total_bytes>; anything else increments
C<unknown> (C<SEC-16>). Returns:

    {
        models      => [ { id => ..., tier => ..., kind => ..., files => $n, bytes => $b, unknown => $u }, ... ],
        total_files => $grand_files,
        total_bytes => $grand_bytes,
        errors      => [ { id => ..., error => ... }, ... ],
    }

=head2 C<< $stm->build_engines( %opts ) >>

Acquires C<.stm.base.lock> and builds or installs configured engines matching
optional C<< engine_ids => \@ids >>. Accepts C<skip_build>, C<skip_python>,
C<resume>, C<jobs>, C<retries>, C<archive_engines>, C<fail_fast>, C<capture>,
C<trust_config> (defaults to C<< $stm->trust_config >>), and
C<allow_unverified> (overrides pinned 64-hex C<sha256> verification for
C<release_binary> engines). Returns
C<< { ok => $bool, built => \@results, failed_env => \%err_by_id } >>.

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
C<skip_python>, C<skip_models>, C<resume>, C<verify> (passing C<< verify => 0 >>
also sets C<< allow_unverified => 1 >> for C<release_binary> engines),
C<progress>, C<retries>, C<retry_passes>, C<retry_wait>, C<backoff_base>,
C<timeout>, C<archive_engines>, C<fail_fast>, C<quiet>, C<capture>, and
C<trust_config>. Returns
C<< { ok => $bool, exit_code => $rc, built => \@built, failed_env => \%fe, failed_models => \%fm, transfer => $pool_res, installed => \%new } >>.

=head2 C<< $stm->verify( %opts ) >>

Performs a deep uncached on-disk SHA256 integrity audit (intentionally
bypassing C<.verified_hashes.json>) via L<AI::SaveTheModels::Integrity::Auditor>:

=over 4

=item *

B<Online mode> (default): Audits selected C<tiers> / C<models> against live
remote digests from C<< verify_sources => ['huggingface', 'theaidb'] >>.

=item *

B<Air-gapped offline mode> (C<< offline => 1 >>): Audits C<< $stm->models_dir >>
against a local C<manifest> JSON file (default C<< E<lt>models_dirE<gt>/manifest.json >>),
verifying its detached C<.sig> Ed25519 signature against C<public_key> (or
explicit C<sig_path>) when supplied. Supports C<< strict => 1 >> to fail on
unlisted extra files in C<models_dir> and C<< allow_empty => 1 >> to permit
zero-entry manifests.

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
and C<append> (comment-preserving YAML append under C<< E<lt>configE<gt>.lock >>).

=head2 C<< $stm->check_updates( %opts ) >>

Compares remote repository file trees for selected C<tiers> / C<models> against
local files on disk without hashing (checking ASCII non-negative integer remote
sizes against non-symlink local sizes), returning
C<< { updates => \@diffs, warnings => \@warns } >>.

=head2 C<< $stm->run_model( $model_id, %opts ) >>

Resolves and launches an installed model via its configured engine driver
without invoking C</bin/sh> or C<cmd.exe>. Accepts C<quant>, C<host> (default
C<'127.0.0.1'>), C<port> (default C<8080>), C<cli>, C<server>, C<dry_run>,
C<trust_config> (defaults to C<< $stm->trust_config >>), and
C<< extra_args => \@argv >>.

=head2 C<< $stm->export_launcher( $dest_path = undef, %opts ) >>

Acquires C<.stm.base.lock> and generates a standalone mode-C<0755> core-Perl
C<run_model.pl> script at C<$dest_path> (default C<< E<lt>base_dirE<gt>/run_model.pl >>)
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

Return the canonical lockfile paths C<< E<lt>base_dirE<gt>/.stm.base.lock >> and
C<< E<lt>models_dirE<gt>/.stm.lock >>.

=head1 CONCURRENCY, LOCKING & CRASH SAFETY

Mutating operations acquire non-blocking C<O_NOFOLLOW> + C<FD_CLOEXEC>
C<flock()> advisory locks in sorted canonical path order via
C<AI::SaveTheModels::Platform::with_locks> across C<.stm.lock> (models &
ledger), C<.stm.base.lock> (engines & installed catalog), and
C<< E<lt>configE<gt>.lock >> (YAML append/remove). Locks are PID-reentrant
within the same process and are never unlinked on release.

Downloads stage into C<< E<lt>fileE<gt>.part >> with two-round HTTP Range
recovery, verify SHA256 incrementally (8 MiB/tick) in the supervisor loop,
close handles prior to cross-platform C<atomic_replace>, and flush
C<.verified_hashes.json> periodically and on
C<SIGINT>/C<SIGTERM>/C<SIGHUP>/C<SIGBREAK>.

=head1 SECURITY INVARIANTS

=over 4

=item *

B<Default-deny untrusted config guardrails (C<SEC-03>):> C<trust_config>
defaults to C<0>, blocking sensitive C<engines[].env> overrides, unsafe
CMake/Cargo/Make flags, non-standard URL/VCS/local-path pip specs, and
C<system_tool> / path-qualified / out-of-tree C<Generic> binaries unless opted
in via C<< trust_config => 1 >> or C<--trust-config>.

=item *

B<Safe dynamic module loading (C<SEC-04>):> C<doctor()> probes optional CPAN
and C<Alien::*> modules via block C<eval { require $file; 1 }> rather than
string C<eval>.

=item *

B<Anchored cache directory (C<SEC-05>):> Relative C<sources.theaidb.cache_dir>
paths are anchored under user-owned C<base_dir> rather than CWD to prevent
local cache poisoning.

=item *

B<Strict ASCII integer sizes (C<SEC-16>):> C<measure_size()> and
C<check_updates()> accept only ASCII non-negative integers (C<\A[0-9]+\z>)
when summing or comparing remote file sizes.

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

=head1 DIAGNOSTICS

Error strings from engine builds, model resolution, and update checks are
sanitized via L<AI::SaveTheModels::Security/sanitize_print> before being
stored in C<failed_env>, C<failed_models>, C<errors>, or C<warnings>.

=over 4

=item C<ERROR: Engine build failed (--fail-fast) for 'E<lt>idE<gt>': ...>

Thrown by C<build_engines()> / C<pull()> when C<< fail_fast => 1 >> and an
engine build or install fails.

=item C<ERROR: Model resolution failed (--fail-fast) for 'E<lt>idE<gt>': ...>

Thrown by C<pull()> when C<< fail_fast => 1 >> and a source fails to resolve
a model's file list.

=item C<ERROR: Unknown model 'E<lt>idE<gt>' in configuration.>

Thrown by C<run_model()> when C<$model_id> is absent from C<ai_config.yaml>.

=item C<ERROR: Model 'E<lt>idE<gt>' is not installed in catalog or 'E<lt>dirE<gt>'.>

Thrown by C<run_model()> when neither C<.installed_catalog.json> nor
C<< E<lt>models_dirE<gt>/E<lt>idE<gt> >> exists.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Configuration is loaded from C<config_file> (default C<ai_config.yaml>) in
either v1 (C<infra:> + C<python:>) or v2 (C<schema_version: 2>, C<engines:>)
YAML format. Optional environment variables: C<HF_TOKEN> (scoped strictly to
C<https://huggingface.co>), C<HOST>/C<PORT> (server bind defaults), and
C<CUDA_VISIBLE_DEVICES>, C<GGML_VK_VISIBLE_DEVICES>, C<HIP_VISIBLE_DEVICES>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

Core modules: L<File::Basename>, L<File::Spec>.

=item *

CPAN modules: L<Feature::Compat::Try>, L<Moo>, L<Types::Standard> (plus
transitive runtime dependencies such as L<YAML::PP>, L<CryptX>, L<HTTP::Tiny>,
L<IPC::Run3>, and L<Proc::Background> in collaborator modules).

=item *

Distribution modules: L<AI::SaveTheModels::Catalog::Installed>,
L<AI::SaveTheModels::Config::Loader>, L<AI::SaveTheModels::Config::Profiles>,
L<AI::SaveTheModels::Engine::Registry>, L<AI::SaveTheModels::HTTP>,
L<AI::SaveTheModels::Integrity::Auditor>,
L<AI::SaveTheModels::Integrity::License>,
L<AI::SaveTheModels::Integrity::Manifest>, L<AI::SaveTheModels::Platform>,
L<AI::SaveTheModels::Remover>, L<AI::SaveTheModels::Security>,
L<AI::SaveTheModels::Source::Registry>, L<AI::SaveTheModels::Transfer::Pool>.

=back

=head1 INCOMPATIBILITIES

None reported. Physical GPU binary execution has been tested primarily on Linux
(CUDA/Vulkan); Windows, macOS, and BSD portability relies on cross-platform
shims in L<AI::SaveTheModels::Platform> and automated tests.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

C<measure_size()> and C<check_updates()> report files lacking a remote ASCII
byte size as C<unknown> rather than downloading them to measure length.

=item *

When C<build_engines()> or C<pull()> runs without C<fail_fast>, failed engines
return exit code C<1> even when weight downloads succeed cleanly.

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

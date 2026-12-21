package AI::SaveTheModels::Catalog::Installed;
# ABSTRACT: Installed model catalog (.installed_catalog.json) & standalone run_model.pl exporter

use v5.36;

# VERSION

use Moo;
use File::Spec;
use JSON::MaybeXS   qw(decode_json encode_json);
use Path::Tiny      qw(path);
use Types::Standard qw(Str);

use AI::SaveTheModels::Security
  qw(assert_not_symlink atomic_write_raw perl_sq sysopen_nosymlink_ro);

my @CATALOG_KEYS = qw(type dir default mmproj flags vae clip_l t5xxl tier engine);

has catalog_path => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

=for security
Catalog persistence enforces `O_NOFOLLOW` descriptor reads via
`sysopen_nosymlink_ro`, atomic replacement via `atomic_write_raw`, and strict
allowlist filtering (`@CATALOG_KEYS`) dropping nested references and unknown
keys. The generated standalone `run_model.pl` launcher embeds all configured
binary paths, catalog IDs, and field values through `perl_sq` single-quote
escaping and carries two self-contained SEC-13 invariants: `checked_host_port`
validates ASCII-only port digits (`\A[0-9]+\z`), rejects leading-`-` hosts, and
sanitizes error output; `parse_flags` fails closed on unbalanced quotes and
blocks `--host`/`--port` overrides inside catalog flags for server-mode
entries (`llm` and `strata`).

=cut

#-----------------------------------------------------------------------------
# Purpose : Load and decode `.installed_catalog.json` safely without following
#           symlinks, returning an empty hashref on missing or corrupt files.
# Args    : $self - AI::SaveTheModels::Catalog::Installed instance.
# Returns : HashRef mapping model ID => entry HashRef (empty on error/missing).
# Throws  : None (traps open/read/JSON errors internally).
#-----------------------------------------------------------------------------
sub load ($self) {
    my $p = $self->catalog_path;
    return {} unless defined $p && length $p && !-l $p && -f $p;
    my $raw = eval {
        my $fh = sysopen_nosymlink_ro($p);
        local $/;    # Slurp entire JSON catalog in one read from open fd
        my $buf = <$fh>;
        close $fh;
        $buf;
    };
    return {} if $@ || !defined $raw || !length $raw;
    my $data = eval { decode_json($raw) };
    return ( !$@ && ref($data) eq 'HASH' ) ? $data : {};
}

#-----------------------------------------------------------------------------
# Purpose : Strip unknown keys and non-scalar values from a catalog entry.
# Args    : $e - Candidate catalog entry HashRef.
# Returns : New HashRef containing only defined scalar `@CATALOG_KEYS`, or
#           undef if `$e` is not a HashRef.
# Throws  : None.
#-----------------------------------------------------------------------------
sub _sanitize_entry ($e) {
    return unless ref($e) eq 'HASH';
    return {
        map  { $_ => $e->{$_} }
        grep { defined $e->{$_} && !ref( $e->{$_} ) } @CATALOG_KEYS
    };
}

#-----------------------------------------------------------------------------
# Purpose : Sanitize and atomically overwrite `.installed_catalog.json`.
# Args    : $self        - AI::SaveTheModels::Catalog::Installed instance.
#           $entries_ref - HashRef of model ID => catalog entry HashRef.
# Returns : HashRef of the sanitized entries written to disk.
# Throws  : Dies on symlink target, write failure, or JSON encoding error.
#-----------------------------------------------------------------------------
sub save ( $self, $entries_ref ) {
    my %clean_map;
    for my $id ( keys %{ $entries_ref // {} } ) {
        my $clean = _sanitize_entry( $entries_ref->{$id} );
        $clean_map{$id} = $clean if $clean;
    }
    atomic_write_raw( $self->catalog_path, encode_json( \%clean_map ) );
    return \%clean_map;
}

#-----------------------------------------------------------------------------
# Purpose : Merge new catalog entries into the existing on-disk catalog,
#           optionally pruning entries whose `default` file no longer exists,
#           and write the result atomically.
# Args    : $self        - AI::SaveTheModels::Catalog::Installed instance.
#           $new_entries - HashRef of model ID => catalog entry HashRef.
#           %opts        - Optional named arguments:
#                          prune => Bool (default 1; drop missing `default`)
# Returns : HashRef of the merged, sanitized entries saved to disk.
# Throws  : Dies on symlink target or atomic write failure.
#-----------------------------------------------------------------------------
sub merge_and_save ( $self, $new_entries, %opts ) {
    # Phase 1: Load and sanitize existing catalog records.
    my $prune = exists $opts{prune} ? $opts{prune} : 1;
    my $raw   = $self->load;
    my %merged;

    for my $id ( keys %$raw ) {
        my $clean = _sanitize_entry( $raw->{$id} );
        $merged{$id} = $clean if $clean;
    }

    # Phase 2: Overlay new sanitized entries by model ID.
    for my $id ( keys %{ $new_entries // {} } ) {
        my $clean = _sanitize_entry( $new_entries->{$id} );
        $merged{$id} = $clean if $clean;
    }

    # Phase 3: Prune stale records pointing to removed default model files.
    if ($prune) {
        for my $id ( keys %merged ) {
            my $def = $merged{$id}{default};
            delete $merged{$id} if defined $def && length($def) && !-e $def;
        }
    }

    # Phase 4: Persist merged catalog atomically.
    atomic_write_raw( $self->catalog_path, encode_json( \%merged ) );
    return \%merged;
}

#-----------------------------------------------------------------------------
# Purpose : Emit a self-contained executable `run_model.pl` launcher script
#           embedding the sanitized catalog and resolved engine binary paths
#           with mode 0755.
# Args    : $self      - AI::SaveTheModels::Catalog::Installed instance.
#           $dest_path - Output script path (must not be a symlink).
#           %opts      - Optional named arguments:
#                        catalog     => HashRef (default $self->load)
#                        llama_bin   => Str (default 'llama-server')
#                        sd_bin      => Str (default 'sd-cli')
#                        whisper_bin => Str (default 'whisper-cli')
#                        strata_bin  => Str (default 'strata-server')
#                        venv_py     => Str (default 'python3')
# Returns : The written `$dest_path` string.
# Throws  : Dies if `$dest_path` is a symlink or atomic write fails.
#-----------------------------------------------------------------------------
sub export_standalone_launcher ( $self, $dest_path, %opts ) {
    assert_not_symlink($dest_path);

    my $catalog     = $opts{catalog}     // $self->load;
    my $llama_bin   = $opts{llama_bin}   // 'llama-server';
    my $sd_bin      = $opts{sd_bin}      // 'sd-cli';
    my $whisper_bin = $opts{whisper_bin} // 'whisper-cli';
    my $strata_bin  = $opts{strata_bin}  // 'strata-server';
    my $venv_py     = $opts{venv_py}     // 'python3';

    my $code
      = "#!/usr/bin/env perl\n"
      . "# Generated by AI::SaveTheModels (stm export-launcher)\n"
      . "use strict;\n"
      . "use warnings;\n"
      . "use File::Find qw(find);\n"
      . "use File::Spec;\n"
      . "use Text::ParseWords qw(shellwords);\n\n"
      . 'my $llama_bin   = '
      . perl_sq($llama_bin) . ";\n"
      . 'my $sd_bin      = '
      . perl_sq($sd_bin) . ";\n"
      . 'my $whisper_bin = '
      . perl_sq($whisper_bin) . ";\n"
      . 'my $strata_bin  = '
      . perl_sq($strata_bin) . ";\n"
      . 'my $venv_py     = '
      . perl_sq($venv_py) . ";\n\n"
      . "my %CATALOG = (\n";

    for my $id ( sort keys %$catalog ) {
        my $e = _sanitize_entry( $catalog->{$id} );
        next unless $e;
        my @pairs = map { perl_sq($_) . ' => ' . perl_sq( $e->{$_} ) }
          grep { defined $e->{$_} } @CATALOG_KEYS;
        $code .= '    ' . perl_sq($id) . ' => { ' . join( ', ', @pairs ) . " },\n";
    }

    $code .= <<'LAUNCHER_BODY';
);

sub launch {
    my (@cmd) = @_;
    die "Empty launch command\n" unless @cmd;
    if ($^O eq 'MSWin32') {
        my $rc = system({ $cmd[0] } @cmd);
        die "launch failed: $!\n" if $rc < 0;
        exit($rc >> 8);
    }
    exec({ $cmd[0] } @cmd) or die "exec failed: $!\n";
}

sub print_usage {
    my $fh = $_[0] || *STDOUT;
    print $fh "Usage:\n"
      . "  $0 --help | -h\n"
      . "  $0 <llm_id> [--quant PATTERN] [extra llama-server args...]\n"
      . "  $0 <image_id> [--quant PATTERN] \"prompt\" [output.png] [extra sd-cli args...]\n"
      . "  $0 <whisper_id> [extra whisper-cli args...]\n"
      . "  $0 <strata_id> [extra strata args...]\n"
      . "  $0 <python_id>\n\n"
      . "Environment Variables:\n"
      . "  HOST (default 127.0.0.1), PORT (default 8080)\n"
      . "  CUDA_VISIBLE_DEVICES, GGML_VK_VISIBLE_DEVICES, HIP_VISIBLE_DEVICES\n\n"
      . "Installed Models:\n";
    if (%CATALOG) {
        printf $fh "  %-24s (%s)\n", $_, ($CATALOG{$_}{type} // 'unknown')
          for sort keys %CATALOG;
    } else {
        print $fh "  (none)\n";
    }
}

sub pick_quant {
    my ($dir, $pattern, $fallback) = @_;
    return $fallback unless defined $pattern && length $pattern;
    my @hits;
    find(sub {
        return unless !-l $_ && -f _ && /\.gguf$/i && $_ !~ /mmproj/i;
        push @hits, File::Spec->canonpath($File::Find::name)
          if $File::Find::name =~ /\Q$pattern\E/i;
    }, $dir);
    return (sort @hits)[0] if @hits;
    die "No GGUF matching '$pattern' found in $dir\n";
}

sub _clean_msg {
    my ($s) = @_;
    $s //= '';
    $s =~ s/[\x00-\x1f\x7f]//g;
    $s =~ s/(?:\xc2[\x80-\x9f]|\xe2\x80[\x8e\x8f\xaa-\xae]|\xe2\x81[\xa6-\xa9])//g;
    return $s;
}

# Security invariant (SEC-13): Enforce strict ASCII port digits (\A[0-9]+\z) without
# trailing-newline matching, reject leading-'-' hosts, and sanitize error output.
sub checked_host_port {
    my $host = (defined $ENV{HOST} && length $ENV{HOST}) ? $ENV{HOST} : '127.0.0.1';
    die "Invalid HOST '" . _clean_msg($host) . "'\n"
      if $host =~ /[\s\x00-\x1f\x7f]/
      || $host =~ /(?:\xc2[\x80-\x9f]|\xe2\x80[\x8e\x8f\xaa-\xae]|\xe2\x81[\xa6-\xa9])/
      || $host =~ /\A-/;
    my $port = (defined $ENV{PORT} && length $ENV{PORT}) ? $ENV{PORT} : 8080;
    die "Invalid PORT '" . _clean_msg($port) . "' (expected 1-65535)\n"
      unless $port =~ /\A[0-9]+\z/ && $port >= 1 && $port <= 65535;
    return ($host, int($port));
}

# Security invariant (SEC-13): Fail closed on unbalanced quotes in model flags and
# prevent catalog flags from overriding loopback --host/--port defaults.
sub parse_flags {
    my ($raw, $forbid_bind) = @_;
    return () if !defined($raw) || $raw !~ /\S/;
    my @toks = shellwords($raw);
    die "Unbalanced quotes in model flags: '" . _clean_msg($raw) . "'\n" unless @toks;
    for my $t (@toks) {
        die "Invalid control character in model flags\n" if $t =~ /[\x00\r\n]/;
        if ($forbid_bind && $t =~ /\A--(?:host|port)(?:=|\z)/) {
            die "Refusing network bind flag '" . _clean_msg($t)
              . "' in catalog flags; set HOST/PORT instead.\n";
        }
    }
    return @toks;
}

if (!@ARGV) {
    print_usage(*STDERR);
    exit 2;
}
if ($ARGV[0] eq '-h' || $ARGV[0] eq '--help') {
    print_usage(*STDOUT);
    exit 0;
}

my $id = shift @ARGV;
my $m  = $CATALOG{$id};
if (!$m) {
    warn "Unknown model '$id'.\n\n";
    print_usage(*STDERR);
    exit 2;
}

my $quant_opt = '';
if (@ARGV && $ARGV[0] =~ /^--quant=(.+)$/) {
    $quant_opt = $1;
    shift @ARGV;
} elsif (@ARGV >= 2 && $ARGV[0] eq '--quant') {
    shift @ARGV;
    $quant_opt = shift @ARGV;
}

my $type       = $m->{type} // 'python';
my @base_flags = parse_flags($m->{flags} // '', ($type eq 'llm' || $type eq 'strata') ? 1 : 0);

if ($type eq 'llm') {
    my $gguf = pick_quant($m->{dir}, $quant_opt, $m->{default});
    my ($host, $port) = checked_host_port();
    my @cmd  = ($llama_bin, '-m', $gguf, @base_flags, '--host', $host, '--port', $port);
    push @cmd, ('--mmproj', $m->{mmproj}) if $m->{mmproj};
    push @cmd, @ARGV;
    print "==> Launching $id ($gguf) on http://$host:$port\n";
    launch(@cmd);
}
elsif ($type eq 'sd_flux' || $type eq 'sd_single') {
    my $is_flux = $type eq 'sd_flux';
    my @m_args  = $is_flux
      ? ('--diffusion-model', pick_quant($m->{dir}, $quant_opt, $m->{default}),
         '--vae', $m->{vae}, '--clip_l', $m->{clip_l}, '--t5xxl', $m->{t5xxl})
      : ('-m', $m->{default});
    my $prompt = shift @ARGV;
    die "Usage: $0 $id \"prompt\" [output.png] [extra sd-cli args...]\n"
      unless defined $prompt && length $prompt;
    my $out = (@ARGV && defined $ARGV[0] && length $ARGV[0] && $ARGV[0] !~ /^-/)
      ? shift @ARGV
      : "${id}_out.png";
    launch($sd_bin, @m_args, @base_flags, '-p', $prompt, '-o', $out, @ARGV);
}
elsif ($type eq 'whisper') {
    launch($whisper_bin, '-m', $m->{default}, @base_flags, @ARGV);
}
elsif ($type eq 'strata') {
    my ($host, $port) = checked_host_port();
    launch($strata_bin, '--model', $m->{default}, @base_flags, '--host', $host, '--port', $port, @ARGV);
}
else {
    print "Model path: " . ($m->{default} // '') . "\nPython env: $venv_py\n";
}
LAUNCHER_BODY

    atomic_write_raw( $dest_path, $code, mode => oct('0755') );
    return $dest_path;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::Catalog::Installed - Installed model catalog (.installed_catalog.json) and standalone run_model.pl exporter

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::Catalog::Installed>
distributed as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    use AI::SaveTheModels::Catalog::Installed;

    my $cat = AI::SaveTheModels::Catalog::Installed->new(
        catalog_path => '/var/lib/models/.installed_catalog.json',
    );

    my $entries = $cat->merge_and_save(
        {
            'qwen-small' => {
                type    => 'llm',
                dir     => '/var/lib/models/qwen-small',
                default => '/var/lib/models/qwen-small/model.gguf',
                flags   => '-c 4096',
                tier    => 'small',
                engine  => 'llama.cpp',
            },
        },
        prune => 1,
    );

    $cat->export_standalone_launcher(
        '/var/lib/models/run_model.pl',
        llama_bin => '/opt/llama.cpp/llama-server',
    );

=head1 DESCRIPTION

C<AI::SaveTheModels::Catalog::Installed> manages the JSON index of verified
installed models (C<.installed_catalog.json>) using C<O_NOFOLLOW> reads,
allowlist key sanitization, and atomic writes via
L<AI::SaveTheModels::Security/atomic_write_raw>.

The module can also export a zero-non-core-dependency standalone launcher
script (C<run_model.pl>, mode C<0755>) supporting the following entry types:

=over 4

=item *

C<llm> — Launches C<llama-server> (supporting C<--quant PATTERN>, optional
C<--mmproj>, and validated C<HOST>/C<PORT> defaulting to C<127.0.0.1:8080>).

=item *

C<sd_flux> / C<sd_single> — Launches C<sd-cli> with prompt and output PNG
path (default C<< <id>_out.png >>).

=item *

C<whisper> — Launches C<whisper-cli> with the model file and extra args.

=item *

C<strata> — Launches C<strata-server> with validated C<HOST>/C<PORT>
defaulting to C<127.0.0.1:8080>.

=item *

Other types (for example C<python>) — Prints the resolved model path and
configured Python interpreter.

=back

=head2 Generated C<run_model.pl> Security Invariants

=over 4

=item *

B<Single-quote escaping:> All embedded binary paths, model IDs, and catalog
values are serialized with L<AI::SaveTheModels::Security/perl_sq>.

=item *

B<Strict bind validation (C<SEC-13>):> C<checked_host_port> rejects whitespace,
control, C1/Bidi bytes, and leading C<-> in C<HOST>, and requires strict ASCII
digits (C<\A[0-9]+\z>, C<1..65535>, coerced with C<int($port)>) for C<PORT>.

=item *

B<Hardened flag parsing (C<SEC-13>):> C<parse_flags> fails closed on
unbalanced quotes from C<Text::ParseWords::shellwords>, rejects NUL/CR/LF
control bytes, and forbids C<--host>/C<--port> overrides inside catalog flags
for server-mode entries (C<llm> and C<strata>).

=item *

B<Direct exec without shell:> Invokes target executables via indirect-object
C<exec { $cmd[0] } @cmd> on POSIX and C<system { $cmd[0] } @cmd> on Windows.

=item *

B<Symlink-safe quant selection:> C<pick_quant> skips symlinks when scanning
for matching C<.gguf> files.

=back

=head1 ATTRIBUTES

=over 4

=item C<catalog_path>

Required C<Str>. Filesystem path to the JSON catalog file (typically
C<< <models_dir>/.installed_catalog.json >>).

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cat->load >>

Opens C<catalog_path> with C<O_NOFOLLOW> (ignoring symlinks and non-regular
files) and decodes its JSON object. Returns an empty hashref if the file is
missing, unreadable, empty, corrupt, or does not decode to a JSON object.

=item C<< $cat->save($entries_ref) >>

Filters each entry in C<$entries_ref> down to defined scalar values in the
allowlist (C<type>, C<dir>, C<default>, C<mmproj>, C<flags>, C<vae>,
C<clip_l>, C<t5xxl>, C<tier>, C<engine>) and atomically writes the JSON object
to C<catalog_path>. Returns the sanitized hashref.

=item C<< $cat->merge_and_save( $new_entries, %opts ) >>

Loads the existing catalog, merges sanitized C<$new_entries> by model ID,
optionally deletes entries whose C<default> path no longer exists on disk
(when C<< prune => 1 >>, the default), and atomically persists the result.
Returns the merged hashref.

=item C<< $cat->export_standalone_launcher( $dest_path, %opts ) >>

Refuses symlink targets and atomically writes a standalone C<run_model.pl>
script (mode C<0755>) to C<$dest_path>. Accepts optional named parameters:
C<catalog> (defaults to C<< $self->load >>), C<llama_bin> (default
C<'llama-server'>), C<sd_bin> (default C<'sd-cli'>), C<whisper_bin> (default
C<'whisper-cli'>), C<strata_bin> (default C<'strata-server'>), and C<venv_py>
(default C<'python3'>). Returns C<$dest_path>.

=back

=head1 DIAGNOSTICS

=head2 Module Diagnostics

=over 4

=item C<ERROR: Refusing symlink ...>

Thrown by L<AI::SaveTheModels::Security/assert_not_symlink> or
L<AI::SaveTheModels::Security/atomic_write_raw> if C<catalog_path> or
C<$dest_path> is a symbolic link.

=back

=head2 Generated C<run_model.pl> Diagnostics

=over 4

=item C<Invalid HOST '...'> / C<Invalid PORT '...' (expected 1-65535)>

Thrown by C<checked_host_port> when C<HOST> or C<PORT> fails validation.

=item C<Unbalanced quotes in model flags: '...'>

Thrown by C<parse_flags> when catalog flags cannot be tokenized cleanly.

=item C<Refusing network bind flag '...' in catalog flags; set HOST/PORT instead.>

Thrown by C<parse_flags> when an C<llm> or C<strata> catalog entry embeds
C<--host> or C<--port> inside C<flags>.

=item C<No GGUF matching '...' found in ...>

Thrown by C<pick_quant> when C<--quant> matches no non-symlinked C<.gguf>
file (excluding C<mmproj> files).

=item C<Unknown model '...'.>

Emitted to C<STDERR> with usage text and exit code C<2>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

This module reads no environment variables itself. The generated
C<run_model.pl> launcher honors:

=over 4

=item C<HOST>

Server bind address for C<llm> and C<strata> launches (default C<127.0.0.1>).

=item C<PORT>

Server TCP port for C<llm> and C<strata> launches (default C<8080>; ASCII
digits C<1..65535>).

=item C<CUDA_VISIBLE_DEVICES>, C<GGML_VK_VISIBLE_DEVICES>, C<HIP_VISIBLE_DEVICES>

Passed through to the spawned inference engine process unchanged.

=back

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>). The generated C<run_model.pl> uses only
C<strict>, C<warnings>, L<File::Find>, L<File::Spec>, and
L<Text::ParseWords>.

=item *

Core modules: L<File::Spec>.

=item *

CPAN modules: L<Moo>, L<JSON::MaybeXS>, L<Path::Tiny>, L<Types::Standard>.

=item *

Distribution modules: L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported. On native Windows (C<MSWin32>), the generated launcher uses
indirect-object C<system> and propagates its exit code instead of C<exec>.

=head1 BUGS AND LIMITATIONS

=over 4

=item *

C<load> returns an empty hashref silently on corrupt JSON or read failures
rather than throwing, which allows catalog regeneration to recover from
truncated state files.

=item *

C<save> and C<merge_and_save> do not acquire an external advisory lock;
callers coordinating concurrent writers should wrap updates in a lock via
L<AI::SaveTheModels::Platform/with_locks>.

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

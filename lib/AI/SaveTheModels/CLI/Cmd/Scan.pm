package AI::SaveTheModels::CLI::Cmd::Scan;
# ABSTRACT: Discover permissively licensed open-weight models from Hugging Face or theaidb.org

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc =>
  'Discover new permissively licensed models from Hugging Face or theaidb.org';

use AI::SaveTheModels::Security qw(sanitize_print);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option source => (
    is      => 'ro',
    format  => 's',
    default => sub {'huggingface'},
    doc     => 'Discovery source: huggingface (hf) or theaidb (default: huggingface)',
);

option author => (
    is         => 'ro',
    format     => 's',
    repeatable => 1,
    default    => sub { [] },
    doc        => 'Author/organization to scan (repeatable)',
);

option search => (
    is         => 'ro',
    format     => 's',
    repeatable => 1,
    default    => sub { [] },
    doc        => 'Search substring query (repeatable)',
);

option filter => (
    is         => 'ro',
    format     => 's',
    repeatable => 1,
    default    => sub { [] },
    doc        => 'Hub/registry tag filter (repeatable)',
);

option trending => (
    is  => 'ro',
    doc => 'Query trending models (supported by --source theaidb)',
);

option limit => (
    is      => 'ro',
    format  => 'i',
    default => sub {50},
    doc     => 'Maximum results per query (default: 50)',
);

option sort => (
    is      => 'ro',
    format  => 's',
    default => sub {'lastModified'},
    doc     => 'Sort field (lastModified|downloads|likes|createdAt)',
);

option match => (
    is     => 'ro',
    format => 's',
    doc    => 'Only include repo IDs matching regex',
);

option exclude => (
    is     => 'ro',
    format => 's',
    doc    => 'Exclude repo IDs matching regex',
);

option include_gated => (
    is  => 'ro',
    doc => 'Include gated repositories (excluded by default)',
);

option permissive_only => (
    is        => 'ro',
    negatable => 1,
    default   => sub {1},
    doc       => 'Enforce permissive SPDX license allowlist (default: on)',
);

option allow_any_license => (
    is  => 'ro',
    doc => 'Alias for --no-permissive-only',
);

option licenses => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated license IDs replacing built-in permissive allowlist',
);

option add_license => (
    is         => 'ro',
    format     => 's',
    repeatable => 1,
    default    => sub { [] },
    doc        => 'Add an extra license ID to the allowlist (repeatable)',
);

option api_license_filter => (
    is  => 'ro',
    doc => 'Also pass license:<id> query filters to remote API',
);

option inspect_files => (
    is  => 'ro',
    doc => 'Inspect remote file trees to detect GGUFs and report exact sizes',
);

option tier => (
    is      => 'ro',
    format  => 's',
    default => sub {'sweetspot'},
    doc     => 'Tier label for generated YAML entries (default: sweetspot)',
);

option kind => (
    is      => 'ro',
    format  => 's',
    default => sub {'auto'},
    doc     => 'Model kind: auto | hf_gguf | hf_snapshot (default: auto)',
);

option dry_run => (
    is  => 'ro',
    doc => 'Preview candidates and YAML without writing --out or modifying --config',
);

option out => (
    is     => 'ro',
    format => 's',
    doc    => 'Write candidate YAML entries to a standalone file',
);

option append => (
    is  => 'ro',
    doc => 'Append new entries cleanly to --config preserving comments',
);

=for architecture
Wraps `AI::SaveTheModels::scan` to query remote registries (Hugging Face Hub
or theaidb.org), filter against configured models, gated flags, regexes, and
SPDX permissive license allowlists, and emit YAML either to STDOUT (`--dry-run`),
to a standalone file (`--out`), or cleanly appended to `ai_config.yaml`
(`--append`, comment-preserving under `ai_config.yaml.lock`). All remote
warnings and candidate metadata fields pass through `sanitize_print` before
printing to protect terminals from C0/C1/Bidi escape injection.

=cut

#-----------------------------------------------------------------------------
# Purpose : Discover permissively licensed models from Hugging Face or
#           theaidb.org, display sanitized candidates, and emit/append YAML.
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Scan instance.
# Returns : 0.
# Throws  : Propagates HTTP, config-lock, or validation errors from scan().
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Resolve effective license policy (--allow-any-license overrides).
    my $app        = $self->build_app;
    my $permissive = $self->allow_any_license ? 0 : ( $self->permissive_only ? 1 : 0 );

    # Phase 2: Execute remote discovery and deduplication/license filtering.
    my $res = $app->scan(
        source             => $self->source,
        authors            => $self->author,
        searches           => $self->search,
        filters            => $self->filter,
        trending           => $self->trending ? 1 : 0,
        limit              => $self->limit,
        sort               => $self->sort,
        match              => $self->match,
        exclude            => $self->exclude,
        include_gated      => $self->include_gated ? 1 : 0,
        permissive_only    => $permissive,
        licenses           => $self->split_csv( $self->licenses ),
        add_licenses       => $self->add_license,
        api_license_filter => $self->api_license_filter ? 1 : 0,
        inspect_files      => $self->inspect_files      ? 1 : 0,
        tier               => $self->tier,
        kind               => $self->kind,
        dry_run            => $self->dry_run ? 1 : 0,
        out                => $self->out,
        append             => $self->append ? 1 : 0,
    );

# Phase 3: Print terminal-sanitized warnings, candidate rows, and summary.
# Security invariant (SEC-15): Sanitize remote discovery warnings and metadata before terminal output.
    for my $w ( @{ $res->{warnings} } ) {
        warn "WARN: " . sanitize_print($w) . "\n";
    }

    for my $c ( @{ $res->{candidates} } ) {
        printf "  [NEW %-11s] %-42s (lic: %-12s src: %s)\n",
          sanitize_print( $c->{kind} ),
          sanitize_print( $c->{repo} ),
          sanitize_print( $c->{license} ),
          sanitize_print( $c->{source} );
    }

    my $st = $res->{stats};
    printf
      "==> Summary: %d new | %d known | %d skipped(license) | %d skipped(gated) | %d skipped(regex)\n",
      $st->{candidates}, $st->{known}, $st->{license}, $st->{gated}, $st->{regex};

    # Phase 4: Report dry-run preview, --out file, or --append target.
    if ( $self->dry_run && length $res->{yaml_snippet} ) {
        print "\n--- Dry-Run YAML Preview (not written) ---\nmodels:\n" . $res->{yaml_snippet};
    }
    elsif ( $res->{wrote_out} ) {
        print "==> Wrote candidate YAML to $res->{wrote_out}\n";
    }
    if ( $res->{appended_to} ) {
        print "==> Appended "
          . scalar( @{ $res->{candidates} } )
          . " model(s) to $res->{appended_to}\n";
    }
    return 0;
}

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Scan - stm scan subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Scan> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm scan --source theaidb --search Qwen --limit 10 --dry-run
    stm scan --source huggingface --author answerdotai --tier encoders --append

=head1 DESCRIPTION

Implements C<stm scan> for discovering permissively licensed models from
Hugging Face or C<theaidb.org>, previewing YAML (C<--dry-run>), writing
staging YAML (C<--out>), or comment-preserving appending (C<--append>).

All remote warnings and metadata fields are sanitized via
L<AI::SaveTheModels::Security/sanitize_print> before display to block C0, C1,
and Unicode Bidi override/isolate control sequences.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--source NAME>

String. Discovery source: C<huggingface> (alias C<hf>) or C<theaidb> (default:
C<huggingface>).

=item C<--author ORG>

String (repeatable). Author or organization to scan.

=item C<--search TERM>

String (repeatable). Search substring query.

=item C<--filter TAG>

String (repeatable). Hub/registry tag filter.

=item C<--trending>

Boolean flag (default: off). Query trending models (supported by
C<--source theaidb>).

=item C<--limit N>

Integer. Maximum results per query (default: C<50>).

=item C<--sort FIELD>

String. Sort field: C<lastModified>, C<downloads>, C<likes>, or C<createdAt>
(default: C<lastModified>).

=item C<--match REGEX>

String. Only include repository IDs matching this regex.

=item C<--exclude REGEX>

String. Exclude repository IDs matching this regex.

=item C<--include-gated>

Boolean flag (default: off). Include gated repositories (excluded by default).

=item C<--permissive-only> / C<--no-permissive-only>

Negatable boolean flag (default: on / C<1>). Enforce the permissive SPDX
license allowlist.

=item C<--allow-any-license>

Boolean flag (default: off). Alias for C<--no-permissive-only>.

=item C<--licenses LIST>

String. Comma-separated license IDs replacing the built-in permissive
allowlist.

=item C<--add-license ID>

String (repeatable). Add an extra license ID to the allowlist.

=item C<--api-license-filter>

Boolean flag (default: off). Also pass C<license:E<lt>idE<gt>> query filters to
the remote API.

=item C<--inspect-files>

Boolean flag (default: off). Inspect remote file trees to detect GGUFs and
report exact sizes.

=item C<--tier NAME>

String. Tier label for generated YAML entries (default: C<sweetspot>).

=item C<--kind KIND>

String. Model kind: C<auto>, C<hf_gguf>, or C<hf_snapshot> (default: C<auto>).

=item C<--dry-run>

Boolean flag (default: off). Preview candidates and YAML without writing
C<--out> or modifying C<--config>.

=item C<--out FILE>

String. Write candidate YAML entries to a standalone file.

=item C<--append>

Boolean flag (default: off). Append new entries cleanly to C<--config>
preserving comments.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Invokes C<< $app->scan >>, prints sanitized warnings, candidate rows, summary
counts, and YAML preview/output notices, and returns C<0>.

=back

=head1 DIAGNOSTICS

=over 4

=item C<WARN: E<lt>messageE<gt>>

Sanitized non-fatal warning from remote discovery endpoints.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Honors C<HF_TOKEN> (scoped strictly to C<https://huggingface.co>) when scanning
Hugging Face. C<--append> acquires C<ai_config.yaml.lock>.

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>,
L<AI::SaveTheModels::Security>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

C<--trending> is supported only by C<--source theaidb>.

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

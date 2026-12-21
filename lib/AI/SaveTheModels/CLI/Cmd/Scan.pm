package AI::SaveTheModels::CLI::Cmd::Scan;
# ABSTRACT: Discover permissively licensed open-weight models from Hugging Face or theaidb.org

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Discover new permissively licensed models from Hugging Face or theaidb.org';

use AI::SaveTheModels::Security qw(sanitize_print);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option source => (
    is      => 'ro',
    format  => 's',
    default => sub { 'huggingface' },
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
    default => sub { 50 },
    doc     => 'Maximum results per query (default: 50)',
);

option sort => (
    is      => 'ro',
    format  => 's',
    default => sub { 'lastModified' },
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
    default   => sub { 1 },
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
    default => sub { 'sweetspot' },
    doc     => 'Tier label for generated YAML entries (default: sweetspot)',
);

option kind => (
    is      => 'ro',
    format  => 's',
    default => sub { 'auto' },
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

sub run ($self) {
    my $app = $self->build_app;
    my $permissive = $self->allow_any_license ? 0 : ( $self->permissive_only ? 1 : 0 );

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
        inspect_files      => $self->inspect_files ? 1 : 0,
        tier               => $self->tier,
        kind               => $self->kind,
        dry_run            => $self->dry_run ? 1 : 0,
        out                => $self->out,
        append             => $self->append ? 1 : 0,
    );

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
    printf "==> Summary: %d new | %d known | %d skipped(license) | %d skipped(gated) | %d skipped(regex)\n",
      $st->{candidates}, $st->{known}, $st->{license}, $st->{gated}, $st->{regex};

    if ( $self->dry_run && length $res->{yaml_snippet} ) {
        print "\n--- Dry-Run YAML Preview (not written) ---\nmodels:\n" . $res->{yaml_snippet};
    }
    elsif ( $res->{wrote_out} ) {
        print "==> Wrote candidate YAML to $res->{wrote_out}\n";
    }
    if ( $res->{appended_to} ) {
        print "==> Appended " . scalar( @{ $res->{candidates} } ) . " model(s) to $res->{appended_to}\n";
    }
    return 0;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Scan - stm scan subcommand

=head1 DESCRIPTION

Implements C<stm scan> for discovering permissively licensed models from
Hugging Face or C<theaidb.org>, previewing YAML (C<--dry-run>), writing
staging YAML (C<--out>), or comment-preserving appending (C<--append>).

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

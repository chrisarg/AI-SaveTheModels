package AI::SaveTheModels::CLI::Cmd::Verify;
# ABSTRACT: Online (HF/TheAIDB) and air-gapped offline deep SHA256 weight verification

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Deep on-disk SHA256 integrity audit (online or air-gapped --offline)';

use AI::SaveTheModels::Security qw(sanitize_print);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option offline => (
    is  => 'ro',
    doc => 'Audit offline against a local exported manifest JSON (air-gapped)',
);

option manifest => (
    is     => 'ro',
    format => 's',
    doc    => 'Path to local manifest JSON for --offline verification',
);

option public_key => (
    is     => 'ro',
    format => 's',
    doc    => 'Optional Ed25519 public key (PEM/base64/hex/file) to verify manifest signature',
);

option source => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated online verification sources (e.g. huggingface,theaidb)',
);

option tiers => (
    is      => 'ro',
    format  => 's',
    default => sub { 'all' },
    doc     => 'Comma-separated model tiers to audit online (default: all)',
);

option models => (
    is     => 'ro',
    format => 's',
    doc    => 'Comma-separated specific model IDs to audit online',
);

option strict => (
    is  => 'ro',
    doc => 'Fail offline audit if unlisted extra files are present in --models-dir',
);

sub run ($self) {
    my $app = $self->build_app;
    my $rep = $app->verify(
        offline => $self->offline ? 1 : 0,
        ( defined $self->manifest   ? ( manifest   => $self->manifest )   : () ),
        ( defined $self->public_key ? ( public_key => $self->public_key ) : () ),
        strict => $self->strict ? 1 : 0,
        tiers  => $self->split_csv( $self->tiers ),
        models => $self->split_csv( $self->models ),
        ( defined $self->source ? ( verify_sources => $self->split_csv( $self->source ) ) : () ),
    );

    # Security invariant (SEC-15): Sanitize untrusted manifest/remote fields before terminal output.
    for my $w ( @{ $rep->{warnings} // [] } ) {
        warn "WARN: " . sanitize_print($w) . "\n";
    }
    for my $r ( @{ $rep->{results} } ) {
        printf "[%-7s] %s/%s (%s)\n",
          sanitize_print( $r->{status} ),
          sanitize_print( $r->{model_id} ),
          sanitize_print( $r->{rel_path} ),
          sanitize_print( $r->{detail} );
    }
    if ( @{ $rep->{unlisted} // [] } ) {
        warn "WARN: " . scalar( @{ $rep->{unlisted} } ) . " unlisted file(s) present in models_dir:\n";
        for my $u ( @{ $rep->{unlisted} } ) {
            warn "  [UNLISTED] " . sanitize_print($u) . "\n";
        }
    }
    my $c = $rep->{counts};
    printf "==> Verify (%s) summary: PASS=%d FAIL=%d MISSING=%d NO_HASH=%d\n",
      $rep->{mode}, $c->{PASS}, $c->{FAIL}, $c->{MISSING}, $c->{NO_HASH};

    return $rep->{ok} ? 0 : 1;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Verify - stm verify subcommand

=head1 DESCRIPTION

Implements C<stm verify> for uncached deep SHA256 auditing against live
sources (Hugging Face / C<theaidb.org>) or air-gapped local manifests
(C<--offline>).

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

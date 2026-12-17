package AI::SaveTheModels::CLI::Cmd::Verify;
# ABSTRACT: Online (HF/TheAIDB) and air-gapped offline deep SHA256 weight verification

use v5.36;

# VERSION

use Moo;
use CLI::Osprey desc => 'Deep on-disk SHA256 integrity audit (online or air-gapped --offline)';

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

sub run ($self) {
    my $app = $self->build_app;
    my $rep = $app->verify(
        offline => $self->offline ? 1 : 0,
        ( defined $self->manifest   ? ( manifest   => $self->manifest )   : () ),
        ( defined $self->public_key ? ( public_key => $self->public_key ) : () ),
        tiers  => $self->split_csv( $self->tiers ),
        models => $self->split_csv( $self->models ),
        ( defined $self->source ? ( verify_sources => $self->split_csv( $self->source ) ) : () ),
    );

    for my $r ( @{ $rep->{results} } ) {
        printf "[%-7s] %s/%s (%s)\n", $r->{status}, $r->{model_id}, $r->{rel_path}, $r->{detail};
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

package AI::SaveTheModels::CLI::Cmd::Run;
# ABSTRACT: Launch an installed model via its configured inference engine

use v5.36;

# VERSION

use Moo;
use CLI::Osprey (
    desc           => 'Launch an installed model (stm run <model_id> [--quant PATTERN] [engine args...])',
    getopt_options => ['pass_through'],
);

with 'AI::SaveTheModels::CLI::Role::CommonOpts';

option quant => (
    is     => 'ro',
    format => 's',
    doc    => 'Case-insensitive GGUF quantization substring override (e.g. Q8_0)',
);

option host => (
    is     => 'ro',
    format => 's',
    doc    => 'Bind address for server engines (default: 127.0.0.1)',
);

option port => (
    is     => 'ro',
    format => 'i',
    doc    => 'Listening port for server engines (default: 8080)',
);

option cli => (
    is  => 'ro',
    doc => 'Use CLI binary (e.g. llama-cli) instead of server mode where applicable',
);

option server => (
    is  => 'ro',
    doc => 'Use server binary (e.g. whisper-server) where applicable',
);

option dry_run => (
    is  => 'ro',
    doc => 'Print resolved launch command without executing the engine',
);

sub run ($self) {
    my @args = @ARGV;
    if ( !@args ) {
        warn "ERROR: Missing <model_id>. Usage: stm run <model_id> [--quant PATTERN] [extra args...]\n";
        return 2;
    }

    my $model_id = shift @args;
    my $app      = $self->build_app;
    my $res      = $app->run_model(
        $model_id,
        quant      => $self->quant,
        host       => $self->host,
        port       => $self->port,
        cli        => $self->cli ? 1 : 0,
        server     => $self->server ? 1 : 0,
        dry_run    => $self->dry_run ? 1 : 0,
        extra_args => \@args,
    );

    if ( ref($res) eq 'HASH' && $res->{info} ) {
        print "Model path: $res->{model_path}\nPython env: $res->{python_env}\n";
        return 0;
    }
    if ( ref($res) eq 'HASH' && $res->{dry_run} ) {
        print join( ' ', @{ $res->{command} } ) . "\n";
        return 0;
    }
    return ref($res) eq 'HASH' ? ( $res->{exit_code} // 0 ) : 0;
}

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Run - stm run subcommand

=head1 DESCRIPTION

Implements C<stm run> to launch installed LLMs, vision/OCR models, FLUX/SDXL
image generators, Whisper models, Strata MoE models, Python snapshots, or
declarative generic engines without shell invocation.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

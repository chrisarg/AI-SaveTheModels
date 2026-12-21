package AI::SaveTheModels::CLI::Cmd::Run;
# ABSTRACT: Launch an installed model via its configured inference engine

use v5.36;

# VERSION

use Moo;
use CLI::Osprey (
    desc => 'Launch an installed model (stm run <model_id> [--quant PATTERN] [engine args...])',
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

#-----------------------------------------------------------------------------
# Purpose : Parse positional <model_id> plus pass-through engine arguments and
#           launch the installed model (or print info / dry-run command vector).
# Args    : $self - AI::SaveTheModels::CLI::Cmd::Run instance.
# Returns : 0 on info/dry-run/clean exit, 2 when <model_id> is missing, or the
#           engine exit_code.
# Throws  : Propagates model lookup, flag-validation, or exec errors from
#           AI::SaveTheModels::run_model.
#-----------------------------------------------------------------------------
sub run ($self) {
    # Phase 1: Require positional <model_id>; remaining @ARGV passes through verbatim.
    my @args = @ARGV;
    if ( !@args ) {
        warn
          "ERROR: Missing <model_id>. Usage: stm run <model_id> [--quant PATTERN] [extra args...]\n";
        return 2;
    }

    # Phase 2: Resolve and launch model (or return dry-run / Python info payload).
    my $model_id = shift @args;
    my $app      = $self->build_app;
    my $res      = $app->run_model(
        $model_id,
        quant      => $self->quant,
        host       => $self->host,
        port       => $self->port,
        cli        => $self->cli     ? 1 : 0,
        server     => $self->server  ? 1 : 0,
        dry_run    => $self->dry_run ? 1 : 0,
        extra_args => \@args,
    );

    # Phase 3: Format non-exec outcomes (info, dry-run) or propagate exit code.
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

1;

__END__

=encoding UTF-8

=head1 NAME

AI::SaveTheModels::CLI::Cmd::Run - stm run subcommand

=head1 VERSION

This documentation refers to C<AI::SaveTheModels::CLI::Cmd::Run> distributed
as part of L<AI::SaveTheModels>.

=head1 SYNOPSIS

    stm run <model_id> [--quant Q8_0] [--host 127.0.0.1] [--port 8080]
            [--cli | --server] [--dry-run] [extra engine args...]

=head1 DESCRIPTION

Implements C<stm run> to launch installed LLMs, vision/OCR models, FLUX/SDXL
image generators, Whisper models, Strata MoE models, Python snapshots, or
declarative generic engines without shell invocation.

Because C<CLI::Osprey> is configured with C<< getopt_options => ['pass_through'] >>,
unrecognized flags after C<E<lt>model_idE<gt>> are forwarded directly to the
engine binary. Model launch flags fail closed on unbalanced quotes and reject
C<--host>/C<--port> overrides inside catalog flags.

=head1 OPTIONS

In addition to global options from L<AI::SaveTheModels::CLI::Role::CommonOpts>:

=over 4

=item C<--quant PATTERN>

String. Case-insensitive GGUF quantization substring override (e.g., C<Q8_0>).

=item C<--host ADDR>

String. Bind address for server engines (default: C<$ENV{HOST}> or
C<127.0.0.1>).

=item C<--port N>

Integer. Listening port for server engines, strictly ASCII digits
C<1>–C<65535> (default: C<$ENV{PORT}> or C<8080>).

=item C<--cli>

Boolean flag (default: off). Use CLI binary (e.g., C<llama-cli>) instead of
server mode where applicable.

=item C<--server>

Boolean flag (default: off). Use server binary (e.g., C<whisper-server>) where
applicable.

=item C<--dry-run>

Boolean flag (default: off). Print resolved launch command vector without
executing the engine.

=back

=head1 SUBROUTINES/METHODS

=over 4

=item C<< $cmd->run >>

Validates presence of C<E<lt>model_idE<gt>>, invokes C<< $app->run_model >>,
handles C<info> and C<dry_run> responses, and returns the engine exit status.

=back

=head1 DIAGNOSTICS

=over 4

=item C<ERROR: Missing E<lt>model_idE<gt>. Usage: stm run E<lt>model_idE<gt> [--quant PATTERN] [extra args...]>

Returned with exit code C<2> when no positional C<model_id> is supplied.

=item C<ERROR: Unbalanced quotes in model flags: '...'>

Emitted when catalog flags cannot be tokenized safely by C<parse_model_flags>.

=item C<ERROR: Refusing network bind flag 'E<lt>tokE<gt>' in model flags; use --host/--port or HOST/PORT instead.>

Emitted when catalog C<flags> attempt to override server bind address or port.

=item C<ERROR: Generic engine 'E<lt>idE<gt>' uses 'system_tool' execution / specifies a path-qualified binary / binary resolves outside managed engine directory ... (requires --trust-config).>

Emitted for restricted C<Generic> engine binaries without global
C<--trust-config>.

=back

=head1 CONFIGURATION AND ENVIRONMENT

Honors C<HOST> (default C<127.0.0.1>) and C<PORT> (default C<8080>), plus GPU
visibility variables (C<CUDA_VISIBLE_DEVICES>, C<GGML_VK_VISIBLE_DEVICES>,
C<HIP_VISIBLE_DEVICES>).

=head1 DEPENDENCIES

=over 4

=item *

Perl 5.36 or later (C<use v5.36;>).

=item *

CPAN modules: L<Moo>, L<CLI::Osprey>.

=item *

Distribution modules: L<AI::SaveTheModels::CLI::Role::CommonOpts>.

=back

=head1 INCOMPATIBILITIES

None reported.

=head1 BUGS AND LIMITATIONS

None reported.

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

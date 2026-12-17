package AI::SaveTheModels::Builder::Make;
# ABSTRACT: GNU Make / gmake engine builder (BSD-aware)

use v5.36;

# VERSION

use Moo;
use File::Spec;

use AI::SaveTheModels::Builder::Command qw(archive_git_source git_sync run_cmd);
use AI::SaveTheModels::Platform qw(detect_jobs find_tool is_bsd);
use AI::SaveTheModels::Security qw(atomic_write_raw);

with 'AI::SaveTheModels::Role::Builder';

sub builder_name ($self) { return 'make'; }

sub is_built ( $self, $spec, $base_dir ) {
    my $src_dir = File::Spec->catdir( $base_dir, $spec->id );
    return -f File::Spec->catfile( $src_dir, '.build_ok' ) ? 1 : 0;
}

sub install ( $self, $spec, $base_dir, %opts ) {
    my $id      = $spec->id;
    my $src_dir = File::Spec->catdir( $base_dir, $id );

    return { ok => 1, skipped => 1, id => $id, build_dir => $src_dir }
      if $opts{resume} && $self->is_built( $spec, $base_dir );

    find_tool('git') or die "ERROR: 'git' not found for building '$id'.\n";
    my $make_tool = ( is_bsd() && find_tool('gmake') ) ? 'gmake' : 'make';
    find_tool($make_tool) or die "ERROR: '$make_tool' not found for building '$id'.\n";

    my $repo = $spec->repo
      or die "ERROR: Engine '$id' (make) requires 'repo'.\n";

    git_sync(
        $repo, $src_dir,
        rev       => $spec->rev,
        recursive => $spec->recursive,
        retries   => $opts{retries} // 3,
        capture   => $opts{capture} // 0,
    );

    my $jobs = int( $opts{jobs} // detect_jobs() );
    $jobs = 1 if $jobs < 1;

    my @cmd = ( $make_tool, '-j', "$jobs", @{ $spec->make_args }, @{ $spec->targets } );
    my $res = run_cmd( \@cmd, cwd => $src_dir, env => $spec->env, capture => $opts{capture} // 0 );
    die "ERROR: $make_tool failed for '$id': $res->{stderr}\n" unless $res->{ok};

    atomic_write_raw( File::Spec->catfile( $src_dir, '.build_ok' ), "ok\n" );

    my $archived;
    if ( $spec->archive_source || $opts{archive_engines} ) {
        $archived = $self->archive( $spec, $base_dir, %opts );
    }

    return { ok => 1, skipped => 0, id => $id, build_dir => $src_dir, archived => $archived };
}

sub archive ( $self, $spec, $base_dir, %opts ) {
    my $src_dir     = File::Spec->catdir( $base_dir, $spec->id );
    my $archive_dir = $opts{archive_dir} // File::Spec->catdir( $base_dir, 'archives' );
    return archive_git_source( $src_dir, $archive_dir, $spec->id, capture => $opts{capture} // 1 );
}

=head1 NAME

AI::SaveTheModels::Builder::Make - GNU Make / gmake engine builder

=head1 DESCRIPTION

Clones or updates a repository and builds targets with C<gmake> (on BSD) or
C<make>, supporting C<--resume> stamps and offline source archival.

=head1 AUTHOR

Christos Argyropoulos <chrisarg@cpan.org>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Christos Argyropoulos. Licensed under the Apache License, Version 2.0.

=cut

1;

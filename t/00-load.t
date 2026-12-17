use v5.36;
use Test2::V0;

ok( eval { require AI::SaveTheModels; 1 }, 'AI::SaveTheModels loads cleanly' )
  or diag($@);

my $stm = AI::SaveTheModels->new;
isa_ok( $stm, 'AI::SaveTheModels' );

done_testing;

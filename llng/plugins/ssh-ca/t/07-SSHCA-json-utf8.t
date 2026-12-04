use warnings;
use Test::More;
use strict;
use JSON;

BEGIN {
    require 't/test-lib.pm';
}

# JSON answers on LLNG < 2.24 (#490): the core encodes the body without its
# utf8 option, so _sendJSON hands it the strings as UTF-8 bytes. _utf8Bytes
# must encode every non-ASCII string once, and leave everything else alone.

require Lemonldap::NG::Portal::Plugins::SSHCA;
my $bytes = \&Lemonldap::NG::Portal::Plugins::SSHCA::_utf8Bytes;

my $data = {
    principals => [ "Jos\x{e9}", "Micha\x{142}", 'ascii' ],
    nested     => { label => "caf\x{e9}" },
    latin1     => "Jos\xe9",    # unflagged: still the character U+00E9
    serial     => 42,
    flag       => JSON::true,
    none       => undef,
};
my $out = $bytes->($data);

is_deeply(
    $out->{principals},
    [ "Jos\xc3\xa9", "Micha\xc5\x82", 'ascii' ],
    'array strings are UTF-8 bytes'
);
ok( !utf8::is_utf8( $out->{principals}->[1] ), '  -> not flagged' );
is( $out->{nested}->{label}, "caf\xc3\xa9", 'nested hash strings too' );
is( $out->{latin1},          "Jos\xc3\xa9", 'an unflagged Latin-1 string too' );
is( $out->{flag},            JSON::true,    'a boolean is kept' );
ok( !defined $out->{none}, 'undef is kept' );
is( $data->{principals}->[0], "Jos\x{e9}", 'the input is not modified' );

# The 2.23 encoder (no utf8 option) then copies the bytes, and keeps numbers
my $json = JSON->new->allow_nonref->canonical->encode(
    { serial => $out->{serial}, p => $out->{principals}->[0] } );
utf8::downgrade($json);
is(
    $json,
    qq({"p":"Jos\xc3\xa9","serial":42}),
    'the 2.23 encoder sends valid UTF-8 and a number'
);
is( JSON::decode_json($json)->{p}, "Jos\x{e9}", '  -> which decodes back' );

done_testing();

use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# The form token of /device must come from the /device page displayed in the
# same SSO session. The token store is shared by all the portal forms, so a
# token got elsewhere (the anonymous login form, another session) lets a
# cross-site page approve the device of an attacker.

my $op = LLNG::Manager::Test->new( {
        ini => {
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com/',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            requireToken                    => 1,
            issuerDBOpenIDConnectActivation => 1,
            customPlugins                   => '::Plugins::OIDCDeviceAuthorization',
            oidcRPMetaDataExportedVars      => { rp => { email => 'mail' } },
            oidcRPMetaDataOptions           => {
                rp => {
                    oidcRPMetaDataOptionsClientID                 => 'rp',
                    oidcRPMetaDataOptionsPublic                   => 1,
                    oidcRPMetaDataOptionsAllowDeviceAuthorization => 1,
                    oidcRPMetaDataOptionsIDTokenSignAlg           => 'RS256',
                }
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);

sub formToken {
    my ($res) = @_;
    my ($token) = $res->[2]->[0] =~ m/name="token"\s+value="([^"]+)"/;
    return $token;
}

# An anonymous visitor gets a token from the login form
sub loginToken {
    return formToken( $op->_get( '/', accept => 'text/html' ) );
}

sub logUser {
    my ($user) = @_;
    my $query =
      buildForm( { user => $user, password => $user, token => loginToken() } );
    return expectCookie(
        $op->_post(
            '/', IO::String->new($query),
            accept => 'text/html',
            length => length($query),
        )
    );
}

sub initiate {
    my $query = buildForm( { client_id => 'rp', scope => 'openid' } );
    my $json  = expectJSON(
        $op->_post(
            '/oauth2/device', IO::String->new($query),
            accept => 'application/json',
            length => length($query),
        )
    );
    $json->{code} = $json->{user_code} =~ s/-//gr;
    return $json;
}

sub deviceToken {
    my ($sid) = @_;
    return formToken(
        $op->_get(
            '/device',
            cookie => "lemonldap=$sid",
            accept => 'text/html'
        )
    );
}

sub submit {
    my ( $init, $sid, $token, %action ) = @_;
    my $query =
      buildForm( { user_code => $init->{code}, token => $token, %action } );
    return $op->_post(
        '/device', IO::String->new($query),
        cookie => "lemonldap=$sid",
        accept => 'text/html',
        length => length($query),
    );
}

sub approved { return ( $_[0]->[2]->[0] // '' ) =~ /deviceApproved/ ? 1 : 0 }

sub pollError {
    my ($init) = @_;
    my $query = buildForm( {
            grant_type  => 'urn:ietf:params:oauth:grant-type:device_code',
            device_code => $init->{device_code},
            client_id   => 'rp',
        }
    );
    my $res = $op->_post(
        '/oauth2/token', IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $json = from_json( $res->[2]->[0] );
    return $json->{access_token} ? 'token issued' : $json->{error};
}

my $victim   = logUser('french');
my $attacker = logUser('rtyler');

# Tokens that were not issued to this session by /device
for my $case (
    [ 'login form token'                 => loginToken() ],
    [ '/device token of another session' => deviceToken($attacker) ],
    [ 'unknown token'                    => 'a' x 64 ],
  )
{
    my ( $name, $token ) = @$case;
    ok( $token, "$name: got one" );
    my $init = initiate();
    ok( !approved( submit( $init, $victim, $token, action => 'approve' ) ),
        '  -> not approved' );
    is( pollError($init), 'authorization_pending', '  -> code still pending' );
    count(3);
}

# Nor can such a token deny
{
    my $init = initiate();
    submit( $init, $victim, loginToken(), action => 'deny' );
    is( pollError($init), 'authorization_pending',
        'login form token: cannot deny either' );
    count(1);
}

# The decision must be explicit
for my $case ( [ 'no action' => () ], [ 'unknown action' => ( action => 'x' ) ] )
{
    my ( $name, @action ) = @$case;
    my $init = initiate();
    my $res  = submit( $init, $victim, deviceToken($victim), @action );
    is( $res->[0], 400, "$name: refused" );
    is( pollError($init), 'authorization_pending', '  -> code still pending' );
    count(2);
}

# The normal way, and the token is used once
{
    my $token = deviceToken($victim);
    my $init  = initiate();
    ok( approved( submit( $init, $victim, $token, action => 'approve' ) ),
        'token of this session: approved' );
    is( pollError($init), 'token issued', '  -> token issued' );
    $init = initiate();
    ok( !approved( submit( $init, $victim, $token, action => 'approve' ) ),
        '  -> not usable twice' );
    count(3);
}

# The session id is not written to the token store
{
    my $ott = $op->p->loadedModules->{
        'Lemonldap::NG::Portal::Plugins::OIDCDeviceAuthorization'}->ott;
    my $get  = $ott->can('getState') ? 'getState' : 'getToken';
    my $data = $ott->$get( deviceToken($victim) );
    ok( $data, 'form token stored' );
    ok( !grep( { ( $_ // '' ) =~ /\Q$victim\E/ } values %$data ),
        '  -> without the session id' );
    count(2);
}

clean_sessions();
done_testing();

use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# The RP access rule (oidcRPMetaDataOptionsRule), which core evaluates at
# /authorize, applies to the approver of a device enrollment: at approval, and
# again before tokens are issued.

my $debug = 'error';

sub rp {
    my ( $client_id, $rule ) = @_;
    return {
        oidcRPMetaDataOptionsDisplayName              => $client_id,
        oidcRPMetaDataOptionsIDTokenExpiration        => 3600,
        oidcRPMetaDataOptionsIDTokenSignAlg           => 'RS256',
        oidcRPMetaDataOptionsClientID                 => $client_id,
        oidcRPMetaDataOptionsPublic                   => 1,
        oidcRPMetaDataOptionsUserIDAttr               => '',
        oidcRPMetaDataOptionsAccessTokenExpiration    => 3600,
        oidcRPMetaDataOptionsBypassConsent            => 1,
        oidcRPMetaDataOptionsRefreshToken             => 1,
        oidcRPMetaDataOptionsAllowDeviceAuthorization => 1,
        ( $rule ? ( oidcRPMetaDataOptionsRule => $rule ) : () ),
    };
}

my $op = LLNG::Manager::Test->new( {
        ini => {
            logLevel                        => $debug,
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com/',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            issuerDBOpenIDConnectActivation => 1,
            customPlugins => '::Plugins::OIDCDeviceAuthorization',
            oidcServiceDeviceAuthorizationExpiration      => 600,
            oidcServiceDeviceAuthorizationPollingInterval => 5,
            oidcServiceDeviceAuthorizationUserCodeLength  => 8,
            oidcRPMetaDataOptions                         => {
                restricted => rp( 'rp_restricted', '$uid eq q{dwho}' ),
                open       => rp('rp_open'),
                granttype  =>
                  rp( 'rp_granttype', '$_oidc_grant_type eq q{device_code}' ),
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);

sub initiate {
    my ($client_id) = @_;
    my $query = buildForm( { client_id => $client_id, scope => 'openid' } );
    my $res   = $op->_post(
        '/oauth2/device',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    return expectJSON($res);
}

sub approve {
    my ( $init, $sid, $action ) = @_;
    ( my $user_code = $init->{user_code} ) =~ s/-//g;

    my $res = $op->_get(
        '/device',
        query  => "user_code=$user_code",
        cookie => "lemonldap=$sid",
        accept => 'text/html',
    );
    my ($csrf) = $res->[2]->[0] =~ m/name="token"\s+value="([^"]+)"/;
    die "no CSRF token" unless $csrf;

    my $query = buildForm( {
            user_code => $user_code,
            action    => $action || 'approve',
            token     => $csrf
        }
    );
    $res = $op->_post(
        '/device',
        IO::String->new($query),
        cookie => "lemonldap=$sid",
        accept => 'text/html',
        length => length($query),
    );
    return $res->[2]->[0] =~ /deviceApproved/ ? 1 : 0;
}

sub exchange {
    my ( $client_id, $init ) = @_;
    my $query = buildForm( {
            grant_type  => 'urn:ietf:params:oauth:grant-type:device_code',
            device_code => $init->{device_code},
            client_id   => $client_id,
        }
    );
    my $res = $op->_post(
        '/oauth2/token',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    return ( $res->[0], from_json( $res->[2]->[0] ) );
}

my $sid_french = login( $op, 'french' );
my $sid_dwho   = login( $op, 'dwho' );

# 1. Approver refused by the rule: nothing is approved, the code stays pending
my $init = initiate('rp_restricted');
ok( !approve( $init, $sid_french ), 'french: approval refused by RP rule' );
my ( $status, $json ) = exchange( 'rp_restricted', $init );
is( $json->{error}, 'authorization_pending', '  -> code still pending' );
ok( !$json->{access_token}, '  -> no token' );
count(3);

# 1b. Nor may this user deny the enrollment of somebody else
approve( $init, $sid_french, 'deny' );
( $status, $json ) = exchange( 'rp_restricted', $init );
is( $json->{error}, 'authorization_pending', 'french: denial refused too' );
count(1);

# 2. Allowed approver, on the very same code
ok( approve( $init, $sid_dwho ), 'dwho: approval accepted' );
( $status, $json ) = exchange( 'rp_restricted', $init );
is( $status, 200, '  -> token exchange succeeds' );
ok( $json->{access_token}, '  -> access_token present' );
count(3);

# 3. No rule: unchanged behaviour
$init = initiate('rp_open');
ok( approve( $init, $sid_french ), 'french: approval on RP without rule' );
( $status, $json ) = exchange( 'rp_open', $init );
ok( $json->{access_token}, '  -> access_token present' );
count(2);

# 4. The rule sees the grant type, at both checks
$init = initiate('rp_granttype');
ok( approve( $init, $sid_french ), '$_oidc_grant_type: approval accepted' );
( $status, $json ) = exchange( 'rp_granttype', $init );
ok( $json->{access_token}, '  -> access_token present' );
count(2);

# 5. Right lost between approval and exchange
$init = initiate('rp_restricted');
ok( approve( $init, $sid_dwho ), 'dwho: approval accepted' );
ok(
    $op->p->getApacheSession(
        $sid_dwho,
        kind => 'SSO',
        info => { uid => 'revoked' }
    ),
    '  -> approver session altered'
);
( $status, $json ) = exchange( 'rp_restricted', $init );
is( $status,        400,             '  -> token exchange refused' );
is( $json->{error}, 'access_denied', '  -> access_denied' );
ok( !$json->{access_token},  '  -> no access token' );
ok( !$json->{refresh_token}, '  -> no refresh token' );
( $status, $json ) = exchange( 'rp_restricted', $init );
is( $json->{error}, 'expired_token', '  -> device code consumed' );
count(7);

clean_sessions();
done_testing();

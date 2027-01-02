use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# An offline refresh token lasts oidcServiceOfflineSessionExpiration, 30 days
# by default, whatever is left of the SSO session of the user who approved the
# device. An online one ends with this session.

my $op = LLNG::Manager::Test->new( {
        ini => {
            logLevel                        => 'error',
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com/',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            timeout                         => 72000,
            issuerDBOpenIDConnectActivation => 1,
            customPlugins         => '::Plugins::OIDCDeviceAuthorization',
            oidcRPMetaDataOptions => {
                rp => {
                    oidcRPMetaDataOptionsDisplayName    => 'RP',
                    oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
                    oidcRPMetaDataOptionsClientID       => 'rp',
                    oidcRPMetaDataOptionsPublic         => 1,
                    oidcRPMetaDataOptionsBypassConsent  => 1,
                    oidcRPMetaDataOptionsAllowOffline   => 1,
                    oidcRPMetaDataOptionsRefreshToken   => 1,
                    oidcRPMetaDataOptionsRedirectUris   => 'http://rp.com/',
                    oidcRPMetaDataOptionsAllowDeviceAuthorization => 1,
                },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);

sub post {
    my ( $path, $form, %opts ) = @_;
    my $query = buildForm($form);
    return $op->_post(
        $path, IO::String->new($query),
        accept => 'application/json',
        length => length($query),
        %opts
    );
}

sub token {
    my $res = post( '/oauth2/token', { client_id => 'rp', @_ } );
    return ( $res->[0], from_json( $res->[2]->[0] ) );
}

sub device_flow {
    my ( $sid, $scope ) = @_;
    my $res  = post( '/oauth2/device', { client_id => 'rp', scope => $scope } );
    my $init = expectJSON($res);
    my $user_code = $init->{user_code} =~ s/-//gr;
    my %browser   = ( cookie => "lemonldap=$sid", accept => 'text/html' );
    $res = $op->_get( '/device', query => "user_code=$user_code", %browser );
    my ($csrf) = $res->[2]->[0] =~ m/name="token"\s+value="([^"]+)"/;
    post( '/device',
        { user_code => $user_code, action => 'approve', token => $csrf },
        %browser );
    my ( $status, $json ) = token(
        grant_type  => 'urn:ietf:params:oauth:grant-type:device_code',
        device_code => $init->{device_code},
    );
    return $json->{refresh_token};
}

sub code_flow {
    my ( $sid, $scope ) = @_;
    my $code = codeAuthorize(
        $op, $sid,
        {
            response_type => 'code',
            scope         => $scope,
            client_id     => 'rp',
            state         => 'xyz',
            redirect_uri  => 'http://rp.com/',
        }
    );
    my $res = codeGrantNoSecret( $op, 'rp', $code, 'http://rp.com/' );
    return expectJSON($res)->{refresh_token};
}

sub renew {
    my ( $status, $json ) =
      token( grant_type => 'refresh_token', refresh_token => $_[0] );
    return $status == 200 ? 'renewed' : $json->{error};
}

# The SSO session opens now, and the device is approved 15 hours later
my $sid = login( $op, 'french' );
Time::Fake->offset('+15h');
my $device  = device_flow( $sid, 'openid offline_access' );
my $browser = code_flow( $sid, 'openid offline_access' );
my $online  = device_flow( $sid, 'openid' );

Time::Fake->offset('+19h');
is( renew($browser), 'renewed', 'SSO session alive: code flow, offline' );
is( renew($device),  'renewed', 'SSO session alive: device flow, offline' );
is( renew($online),  'renewed', 'SSO session alive: device flow, online' );

Time::Fake->offset('+21h');
is( renew($browser), 'renewed', 'SSO session over: code flow, offline' );
is( renew($device),  'renewed', 'SSO session over: device flow, offline' );
isnt( renew($online), 'renewed', 'SSO session over: device flow, online' );

Time::Fake->offset('+30d');
is( renew($browser), 'renewed', '30 days: code flow, offline' );
is( renew($device),  'renewed', '30 days: device flow, offline' );

Time::Fake->offset('+31d');
isnt( renew($browser), 'renewed', '31 days: code flow, offline' );
isnt( renew($device),  'renewed', '31 days: device flow, offline' );

clean_sessions();
done_testing();

use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# The global OIDC activation rule applies to the *approver* of an organization
# enrollment, not to the synthetic device identity, which carries no user
# attribute: it must be evaluated before the oidcDeviceCodeGrant hook.

my $debug = 'error';

sub rp {
    return {
        oidcRPMetaDataOptionsDisplayName              => 'RP',
        oidcRPMetaDataOptionsIDTokenExpiration        => 3600,
        oidcRPMetaDataOptionsIDTokenSignAlg           => 'RS256',
        oidcRPMetaDataOptionsClientID                 => 'rpid',
        oidcRPMetaDataOptionsPublic                   => 1,
        oidcRPMetaDataOptionsUserIDAttr               => '',
        oidcRPMetaDataOptionsAccessTokenExpiration    => 3600,
        oidcRPMetaDataOptionsBypassConsent            => 1,
        oidcRPMetaDataOptionsRefreshToken             => 1,
        oidcRPMetaDataOptionsAllowDeviceAuthorization => 1,
        @_,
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
            issuerDBOpenIDConnectRule       => '$uid eq q{dwho}',
            customPlugins => '::Plugins::OIDCDeviceAuthorization'
              . ' ::Plugins::OIDCDeviceOrganization',
            oidcServiceDeviceAuthorizationExpiration      => 600,
            oidcServiceDeviceAuthorizationPollingInterval => 5,
            oidcServiceDeviceAuthorizationUserCodeLength  => 8,
            oidcRPMetaDataOptions                         => {
                rp =>
                  rp( oidcRPMetaDataOptionsDeviceOwnership => 'organization' )
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);

sub initiate {
    my $query = buildForm( { client_id => 'rpid', scope => 'openid' } );
    my $res   = $op->_post(
        '/oauth2/device',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    my $json = expectJSON($res);
    $json->{code} = $json->{user_code} =~ s/-//gr;
    return $json;
}

# Submit the verification form, return the response body
sub submit {
    my ( $init, $sid, $action ) = @_;
    my $res = $op->_get(
        '/device',
        query  => "user_code=$init->{code}",
        cookie => "lemonldap=$sid",
        accept => 'text/html',
    );
    my ($csrf) = $res->[2]->[0] =~ m/name="token"\s+value="([^"]+)"/;
    die "no CSRF token" unless $csrf;

    my $query = buildForm( {
            user_code => $init->{code},
            action    => $action || 'approve',
            token     => $csrf,
        }
    );
    $res = $op->_post(
        '/device',
        IO::String->new($query),
        cookie => "lemonldap=$sid",
        accept => 'text/html',
        length => length($query),
    );
    return $res->[2]->[0] // '';
}

sub exchange {
    my ($init) = @_;
    my $query = buildForm( {
            grant_type  => 'urn:ietf:params:oauth:grant-type:device_code',
            device_code => $init->{device_code},
            client_id   => 'rpid',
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

my $init = initiate();
unlike( submit( $init, login( $op, 'french' ) ),
    qr/deviceApproved/, 'french: approval refused by the service rule' );
my ( $status, $json ) = exchange($init);
is( $json->{error}, 'authorization_pending', '  -> code still pending' );
count(2);

like( submit( $init, login( $op, 'dwho' ) ),
    qr/deviceApproved/, 'dwho: approval accepted' );
( $status, $json ) = exchange($init);
is( $status, 200, '  -> token exchange succeeds' );
ok( $json->{access_token}, '  -> access_token present' );
count(3);

my $oidc =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};
ok( $oidc->getAccessToken( $json->{access_token} )->data->{_deviceId},
    '  -> for the organization device' );
count(1);

clean_sessions();
done_testing();

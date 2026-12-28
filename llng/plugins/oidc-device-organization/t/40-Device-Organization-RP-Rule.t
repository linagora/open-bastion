use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# The RP access rule applies to the *approver* of an organization enrollment,
# not to the synthetic device identity, which carries no user attribute (nor
# authenticationLevel, which the RP also requires): both must be evaluated
# before the oidcDeviceCodeGrant hook swaps the data.

my $debug = 'error';

my $op = LLNG::Manager::Test->new( {
        ini => {
            logLevel                        => $debug,
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com/',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            issuerDBOpenIDConnectActivation => 1,
            customPlugins => '::Plugins::OIDCDeviceAuthorization'
              . ' ::Plugins::OIDCDeviceOrganization',
            oidcServiceDeviceAuthorizationExpiration      => 600,
            oidcServiceDeviceAuthorizationPollingInterval => 5,
            oidcServiceDeviceAuthorizationUserCodeLength  => 8,
            oidcRPMetaDataOptions                         => {
                org => {
                    oidcRPMetaDataOptionsDisplayName              => 'Org',
                    oidcRPMetaDataOptionsIDTokenExpiration        => 3600,
                    oidcRPMetaDataOptionsIDTokenSignAlg           => 'RS256',
                    oidcRPMetaDataOptionsClientID                 => 'rp_org',
                    oidcRPMetaDataOptionsPublic                   => 1,
                    oidcRPMetaDataOptionsUserIDAttr               => '',
                    oidcRPMetaDataOptionsAccessTokenExpiration    => 3600,
                    oidcRPMetaDataOptionsBypassConsent            => 1,
                    oidcRPMetaDataOptionsAllowDeviceAuthorization => 1,
                    oidcRPMetaDataOptionsDeviceOwnership => 'organization',
                    oidcRPMetaDataOptionsRule            => '$uid eq q{dwho}',
                    oidcRPMetaDataOptionsAuthnLevel      => 1,
                },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);

sub initiate {
    my $query = buildForm( { client_id => 'rp_org', scope => 'openid' } );
    my $res   = $op->_post(
        '/oauth2/device',
        IO::String->new($query),
        accept => 'application/json',
        length => length($query),
    );
    return expectJSON($res);
}

sub approve {
    my ( $init, $sid ) = @_;
    ( my $user_code = $init->{user_code} ) =~ s/-//g;

    my $res = $op->_get(
        '/device',
        query  => "user_code=$user_code",
        cookie => "lemonldap=$sid",
        accept => 'text/html',
    );
    my ($csrf) = $res->[2]->[0] =~ m/name="token"\s+value="([^"]+)"/;
    die "no CSRF token" unless $csrf;

    my $query = buildForm(
        { user_code => $user_code, action => 'approve', token => $csrf } );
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
    my ($init) = @_;
    my $query = buildForm( {
            grant_type  => 'urn:ietf:params:oauth:grant-type:device_code',
            device_code => $init->{device_code},
            client_id   => 'rp_org',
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

my $oidc =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};

# Non-matching approver
my $init = initiate();
ok(
    !approve( $init, login( $op, 'french' ) ),
    'french: approval refused by RP rule'
);
my ( $status, $json ) = exchange($init);
is( $json->{error}, 'authorization_pending', '  -> code still pending' );
count(2);

# Matching approver: the tokens carry the synthetic identity
ok( approve( $init, login( $op, 'dwho' ) ), 'dwho: approval accepted' );
( $status, $json ) = exchange($init);
is( $status, 200, '  -> token exchange succeeds' );
ok( $json->{access_token}, '  -> access_token present' );
count(3);

my $ui = expectJSON( getUserinfo( $op, $json->{access_token} ) );
is( $ui->{sub}, 'rp_org', '  -> sub is the client id' );
ok( $oidc->getAccessToken( $json->{access_token} )->data->{_deviceId},
    '  -> with a device id' );
count(2);

clean_sessions();
done_testing();

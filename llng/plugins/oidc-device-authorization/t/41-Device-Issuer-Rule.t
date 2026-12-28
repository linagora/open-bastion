use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# The global activation rule of the OIDC service (issuerDBOpenIDConnectRule)
# applies to whoever decides on a device enrollment, and again before tokens
# are issued.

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
            customPlugins => '::Plugins::OIDCDeviceAuthorization',
            oidcServiceDeviceAuthorizationExpiration      => 600,
            oidcServiceDeviceAuthorizationPollingInterval => 5,
            oidcServiceDeviceAuthorizationUserCodeLength  => 8,
            oidcRPMetaDataOptions                         => { rp => rp() },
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

# Keep the audit records
my @audit;
{
    no warnings 'redefine';
    no strict 'refs';
    my $plugin = 'Lemonldap::NG::Portal::Plugins::OIDCDeviceAuthorization';
    my $orig   = $plugin->can('auditLog');
    *{"${plugin}::auditLog"} = sub {
        my ( $self, $req, %info ) = @_;
        push @audit, \%info;
        return $orig->( $self, $req, %info );
    };
}

# 1. Refused user: can neither approve nor deny, the code stays pending
my $sid  = login( $op, 'french' );
my $init = initiate();
for my $action (qw(approve deny)) {
    @audit = ();
    my $body = submit( $init, $sid, $action );
    unlike( $body, qr/deviceApproved|deviceDenied/, "french: $action refused" );
    my ($record) =
      grep { $_->{code} eq 'ISSUER_OIDC_DEVICE_AUTH_SERVICE_DENIED' } @audit;
    ok( $record,                   '  -> audited' );
    ok( $record->{user_code_hash}, '  -> with the code index' );
    ok( !grep( { /$init->{code}/i } values %$record ),
        '  -> without the plaintext code' );
    my ( $status, $json ) = exchange($init);
    is( $json->{error}, 'authorization_pending', '  -> code still pending' );
    count(5);
}

# 2. Allowed user, on the very same code
my $sid_dwho = login( $op, 'dwho' );
like( submit( $init, $sid_dwho ), qr/deviceApproved/, 'dwho: approved' );
my ( $status, $json ) = exchange($init);
ok( $json->{access_token}, '  -> access_token present' );
count(2);

# 3. Right lost between approval and exchange
$init = initiate();
like( submit( $init, $sid_dwho ), qr/deviceApproved/, 'dwho: approved' );
ok(
    $op->p->getApacheSession(
        $sid_dwho,
        kind => 'SSO',
        info => { uid => 'revoked' }
    ),
    '  -> approver session altered'
);
( $status, $json ) = exchange($init);
is( $status,        400,             '  -> token exchange refused' );
is( $json->{error}, 'access_denied', '  -> access_denied' );
ok( !$json->{access_token},  '  -> no access token' );
ok( !$json->{refresh_token}, '  -> no refresh token' );
( $status, $json ) = exchange($init);
is( $json->{error}, 'expired_token', '  -> device code consumed' );
count(7);

clean_sessions();
done_testing();

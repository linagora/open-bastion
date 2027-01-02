use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# The refresh token of an organization device goes through the
# oidcGenerateRefreshToken hook with the identity of the device, not that of
# the approver (#518).

our ( @calls, @audit, $refuse );

{

    package t::RefreshTokenHook;
    use Mouse;
    use Lemonldap::NG::Portal::Main::Constants qw(PE_OK PE_ERROR);
    extends 'Lemonldap::NG::Portal::Main::Plugin';

    use constant hook => { oidcGenerateRefreshToken => 'onRefreshToken' };
    sub init { 1 }

    sub onRefreshToken {
        my ( $self, $req, $info, $rp, $offline ) = @_;
        push @main::calls, { %$info, rp => $rp, offline => $offline };
        return PE_ERROR if $main::refuse;
        $info->{added_by_hook} = 'yes';
        return PE_OK;
    }
    $INC{'t/RefreshTokenHook.pm'} = __FILE__;
}

{

    package t::CaptureAudit;
    sub new { return bless {}, shift }

    sub log {
        my ( $self, $req, %info ) = @_;
        push @main::audit, \%info;
        return 1;
    }
}

my $op = LLNG::Manager::Test->new( {
        ini => {
            logLevel                        => 'error',
            domain                          => 'op.com',
            portal                          => 'http://auth.op.com/',
            authentication                  => 'Demo',
            userDB                          => 'Same',
            whatToTrace                     => 'mail',
            issuerDBOpenIDConnectActivation => 1,
            customPlugins =>
              '::Plugins::OIDCDeviceAuthorization'
              . ' ::Plugins::OIDCDeviceOrganization t::RefreshTokenHook',
            oidcRPMetaDataOptions => {
                rp => {
                    oidcRPMetaDataOptionsDisplayName    => 'RP',
                    oidcRPMetaDataOptionsIDTokenSignAlg => 'RS256',
                    oidcRPMetaDataOptionsClientID       => 'rpid',
                    oidcRPMetaDataOptionsPublic         => 1,
                    oidcRPMetaDataOptionsBypassConsent  => 1,
                    oidcRPMetaDataOptionsAllowOffline   => 1,
                    oidcRPMetaDataOptionsRefreshToken   => 1,
                    oidcRPMetaDataOptionsAllowDeviceAuthorization => 1,
                    oidcRPMetaDataOptionsDeviceOwnership => 'organization',
                },
            },
            oidcServicePrivateKeySig => oidc_key_op_private_sig,
            oidcServicePublicKeySig  => oidc_cert_op_public_sig,
        }
    }
);
$op->p->_auditLogger( t::CaptureAudit->new );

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

# Run the whole flow, return the response of the token endpoint
sub device_flow {
    my ( $sid, $scope ) = @_;
    @calls = @audit = ();
    my $init = expectJSON(
        post( '/oauth2/device', { client_id => 'rpid', scope => $scope } ) );
    my $user_code = $init->{user_code} =~ s/-//gr;
    my %browser   = ( cookie => "lemonldap=$sid", accept => 'text/html' );
    my $res = $op->_get( '/device', query => "user_code=$user_code", %browser );
    my ($csrf) = $res->[2]->[0] =~ m/name="token"\s+value="([^"]+)"/;
    post( '/device',
        { user_code => $user_code, action => 'approve', token => $csrf },
        %browser );
    $res = post(
        '/oauth2/token',
        {
            client_id   => 'rpid',
            grant_type  => 'urn:ietf:params:oauth:grant-type:device_code',
            device_code => $init->{device_code},
        }
    );
    return ( $res->[0], from_json( $res->[2]->[0] ) );
}

sub audited {
    my ($code) = @_;
    return grep { $_->{code} eq $code } @audit;
}

my $sid = login( $op, 'french' );

my ( $status, $json ) = device_flow( $sid, 'openid offline_access' );
is( $status, 200, 'tokens issued' );
ok( $json->{refresh_token}, 'with a refresh token' );

is( scalar @calls, 1, 'hook called once' );
is( $calls[0]->{_user}, 'rpid', 'hook gets the identity of the device' );
ok( $calls[0]->{_deviceId}, 'hook gets the device identifier' );
ok( $calls[0]->{offline},   'hook gets the offline flag' );

my $data = $op->p->loadedModules->{
    'Lemonldap::NG::Portal::Plugins::OIDCDeviceAuthorization'}
  ->oidc->getRefreshToken( $json->{refresh_token} )->data;
is( $data->{added_by_hook}, 'yes', 'data added by the hook is stored' );
is( $data->{_deviceId}, $calls[0]->{_deviceId}, 'device identifier kept' );

my @records = audited('ISSUER_OIDC_REFRESH_TOKEN');
is( scalar @records, 1, 'one audit record' );
is( $records[0]->{user}, 'rpid', 'audit record names the device' );

# A plugin refuses the refresh token: the enrolment fails
$refuse = 1;
( $status, $json ) = device_flow( $sid, 'openid offline_access' );
is( $json->{error}, 'server_error', 'refused: server_error' );
ok( !$json->{access_token}, 'refused: no access token' );

clean_sessions();
done_testing();

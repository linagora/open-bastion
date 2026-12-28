use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;
use MIME::Base64 qw(decode_base64);
use URI;

BEGIN {
    require 't/test-lib.pm';
    require 't/oidc-lib.pm';
}

# The authentication level required by the RP (oidcRPMetaDataOptionsAuthnLevel),
# which core enforces at /authorize, applies to the approver of a device
# enrollment: at approval, with a session upgrade, and again before tokens are
# issued.

my $debug = 'error';

# Demo sessions have level 1, the second factor gives 5
my %levels = (
    mfa  => 5,
    low  => 1,
    expr => '$uid eq q{dwho} ? 1 : 5',
    lazy => 5,
);

sub rp {
    my ($name) = @_;
    return {
        oidcRPMetaDataOptionsDisplayName              => $name,
        oidcRPMetaDataOptionsIDTokenExpiration        => 3600,
        oidcRPMetaDataOptionsIDTokenSignAlg           => 'RS256',
        oidcRPMetaDataOptionsClientID                 => "rp_$name",
        oidcRPMetaDataOptionsPublic                   => 1,
        oidcRPMetaDataOptionsUserIDAttr               => '',
        oidcRPMetaDataOptionsAccessTokenExpiration    => 3600,
        oidcRPMetaDataOptionsBypassConsent            => 1,
        oidcRPMetaDataOptionsRefreshToken             => 1,
        oidcRPMetaDataOptionsAllowDeviceAuthorization => 1,
        oidcRPMetaDataOptionsAuthnLevel               => $levels{$name},
    };
}

sub portal {
    my (%extra) = @_;
    return LLNG::Manager::Test->new( {
            ini => {
                logLevel                        => $debug,
                domain                          => 'op.com',
                portal                          => 'http://auth.op.com/',
                authentication                  => 'Demo',
                userDB                          => 'Same',
                issuerDBOpenIDConnectActivation => 1,
                customPlugins        => '::Plugins::OIDCDeviceAuthorization',
                sfOnlyUpgrade        => 1,
                ext2fActivation      => '$uid eq "french"',
                ext2fAuthnLevel      => 5,
                ext2fCodeActivation  => '123456',
                ext2FSendCommand     => 't/sendOTP.pl -uid dwho',
                ext2FValidateCommand => 't/vrfyOTP.pl -uid dwho -code $code',
                oidcServiceDeviceAuthorizationExpiration      => 600,
                oidcServiceDeviceAuthorizationPollingInterval => 5,
                oidcServiceDeviceAuthorizationUserCodeLength  => 8,
                oidcRPMetaDataOptions                         =>
                  { map { ( $_ => rp($_) ) } keys %levels },
                oidcServicePrivateKeySig => oidc_key_op_private_sig,
                oidcServicePublicKeySig  => oidc_cert_op_public_sig,
                %extra,
            }
        }
    );
}

my $op = portal( upgradeSession => 1 );

sub initiate {
    my ($client_id) = @_;
    my $query = buildForm( { client_id => $client_id, scope => 'openid' } );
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

# Submit the verification form, return the response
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
    return $op->_post(
        '/device',
        IO::String->new($query),
        cookie => "lemonldap=$sid",
        accept => 'text/html',
        length => length($query),
    );
}

sub approved {
    my ($res) = @_;
    return ( $res->[2]->[0] // '' ) =~ /deviceApproved/ ? 1 : 0;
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

sub setLevel {
    my ( $sid, $level ) = @_;
    ok(
        $op->p->getApacheSession(
            $sid,
            kind => 'SSO',
            info => { authenticationLevel => $level }
        ),
        "  -> session level set to $level"
    );
    count(1);
}

# Keep the audit records
my @audit;
{
    no warnings 'redefine';
    my $class = ref $op->p;
    my $orig  = $class->can('auditLog');
    no strict 'refs';
    *{"${class}::auditLog"} = sub {
        my ( $self, $req, %info ) = @_;
        push @audit, \%info;
        return $orig->( $self, $req, %info );
    };
    my $plugin = 'Lemonldap::NG::Portal::Plugins::OIDCDeviceAuthorization';
    my $porig  = $plugin->can('auditLog');
    *{"${plugin}::auditLog"} = sub {
        my ( $self, $req, %info ) = @_;
        push @audit, \%info;
        return $porig->( $self, $req, %info );
    };
}

# 1. Insufficient level: not approved, redirected to the session upgrade
my $sid = login( $op, 'french' );

my $oidc =
  $op->p->loadedModules->{'Lemonldap::NG::Portal::Issuer::OpenIDConnect'};
my $init = initiate('rp_mfa');
@audit = ();
my $res = submit( $init, $sid );
is( $res->[0], 302, 'Low level: approval redirects' );
my $location = URI->new( { @{ $res->[1] } }->{Location} );
is(
    $location->host . $location->path,
    'auth.op.com/upgradesession',
    '  -> to the session upgrade'
);
my %q = $location->query_form;
is(
    decode_base64( $q{url} ),
    "http://auth.op.com/device?user_code=$init->{code}",
    '  -> which comes back to the prefilled form'
);
my ($record) =
  grep { $_->{code} eq 'ISSUER_OIDC_DEVICE_AUTH_LEVEL_REQUIRED' } @audit;
ok( $record,                   '  -> audited' );
ok( $record->{user_code_hash}, '  -> with the code index' );
ok( !grep( { /$init->{code}/ } values %$record ),
    '  -> without the plaintext code' );
my ( $status, $json ) = exchange( 'rp_mfa', $init );
is( $json->{error}, 'authorization_pending', '  -> code still pending' );
ok( !grep( { $_->{code} =~ /_DENIED$/ } @audit ),
    '  -> not audited as a denial' );
count(8);

# 2. Upgrade the session and come back
my $pdata = expectCookie( $res, 'lemonldappdata' );
ok(
    $res = $op->_get(
        '/upgradesession',
        query  => $location->query,
        cookie => "lemonldap=$sid; lemonldappdata=$pdata",
        accept => 'text/html',
    ),
    'Upgrade page'
);
my ( $host, $url, $query ) =
  expectForm( $res, undef, '/upgradesession', 'confirm', 'url' );
$pdata = expectCookie( $res, 'lemonldappdata' ) || $pdata;
ok(
    $res = $op->_post(
        '/upgradesession',
        IO::String->new($query),
        cookie => "lemonldap=$sid; lemonldappdata=$pdata",
        accept => 'text/html',
        length => length($query),
    ),
    'Confirm upgrade'
);
$pdata = expectCookie( $res, 'lemonldappdata' ) || $pdata;
( $host, $url, $query ) =
  expectForm( $res, undef, '/ext2fcheck?skin=bootstrap', 'token', 'code' );
$query =~ s/code=/code=123456/;
ok(
    $res = $op->_post(
        '/ext2fcheck',
        IO::String->new($query),
        cookie => "lemonldap=$sid; lemonldappdata=$pdata",
        accept => 'text/html',
        length => length($query),
    ),
    'Second factor'
);
my $newSid = expectCookie($res) || $sid;
expectRedirection( $res, "http://auth.op.com/device?user_code=$init->{code}" );
is( getSession($newSid)->data->{authenticationLevel},
    5, '  -> session upgraded' );
is( expectCookie( $res, 'lemonldappdata' ), '', '  -> pdata cleared' );
ok(
    $res = $op->_get(
        '/device',
        query  => "user_code=$init->{code}",
        cookie => "lemonldap=$newSid",
        accept => 'text/html',
    ),
    'Back to the verification page'
);
like( $res->[2]->[0], qr/value="$init->{code}"/, '  -> prefilled' );
ok( approved( submit( $init, $newSid ) ), 'Approval after the upgrade' );
( $status, $json ) = exchange( 'rp_mfa', $init );
ok( $json->{access_token}, '  -> access_token present' );
count(9);

# 3. A user who can't reach the level is redirected, never approved
$sid  = login( $op, 'rtyler' );
$init = initiate('rp_mfa');
is( submit( $init, $sid )->[0], 302, 'rtyler: sent to the session upgrade' );
ok( !approved( submit( $init, $sid ) ), '  -> still not on second try' );
( $status, $json ) = exchange( 'rp_mfa', $init );
is( $json->{error}, 'authorization_pending', '  -> code still pending' );
count(3);

# 4. A low level session may still deny
$res = submit( $init, $sid, 'deny' );
like( $res->[2]->[0], qr/deviceDenied/, 'Low level: deny accepted' );
( $status, $json ) = exchange( 'rp_mfa', $init );
is( $json->{error}, 'access_denied', '  -> access_denied' );
count(2);

# 5. Sufficient level
$init = initiate('rp_low');
ok( approved( submit( $init, $sid ) ), 'Sufficient level: approved' );
( $status, $json ) = exchange( 'rp_low', $init );
ok( $json->{access_token}, '  -> access_token present' );
count(2);

# 6. Level lost between approval and exchange
$sid = login( $op, 'rtyler' );
setLevel( $sid, 5 );
$init = initiate('rp_mfa');
ok( approved( submit( $init, $sid ) ), 'Level 5: approved' );
setLevel( $sid, 1 );
@audit = ();
( $status, $json ) = exchange( 'rp_mfa', $init );
ok( grep( { $_->{code} eq 'ISSUER_OIDC_DEVICE_AUTH_LEVEL_DENIED' } @audit ),
    '  -> audited as a denial' );
is( $status,        400,             '  -> token exchange refused' );
is( $json->{error}, 'access_denied', '  -> access_denied' );
ok( !$json->{access_token},  '  -> no access token' );
ok( !$json->{refresh_token}, '  -> no refresh token' );
( $status, $json ) = exchange( 'rp_mfa', $init );
is( $json->{error}, 'expired_token', '  -> device code consumed' );
count(7);

# 7. Level given by an expression
$init = initiate('rp_expr');
ok( !approved( submit( $init, $sid ) ), 'Expression: rtyler needs 5' );
my $sid_dwho = login( $op, 'dwho' );
ok( approved( submit( $init, $sid_dwho ) ), '  -> dwho needs 1' );
count(2);

# 8. RP not loaded in this worker at approval (the request was made to
# another one): it is loaded, never skipped
$init = initiate('rp_lazy');
delete $oidc->config_is_loaded->{rp_lazy};
delete $oidc->config_info->{rp_lazy};
delete $oidc->$_->{lazy} for qw(rpOptions rpRules rpLevelRules);
ok( !approved( submit( $init, $sid ) ), 'RP not loaded: not approved' );
ok( $oidc->rpLevelRules->{lazy}, '  -> RP loaded by the submission' );
( $status, $json ) = exchange( 'rp_lazy', $init );
is( $json->{error}, 'authorization_pending', '  -> code still pending' );
setLevel( $sid, 5 );
ok( approved( submit( $init, $sid ) ), '  -> approved at the right level' );
( $status, $json ) = exchange( 'rp_lazy', $init );
ok( $json->{access_token}, '  -> access_token present' );
count(5);

# 9. Session upgrade not available: plain refusal
$op   = portal( upgradeSession => 0 );
$sid  = login( $op, 'french' );
$init = initiate('rp_mfa');
@audit = ();
$res  = submit( $init, $sid );
is( $res->[0], 200, 'Without session upgrade: no redirection' );
# (each record is captured twice, in the plugin and in the portal)
my %codes = map { $_->{code} => 1 } grep { $_->{code} =~ /LEVEL/ } @audit;
is_deeply(
    [ keys %codes ],
    ['ISSUER_OIDC_DEVICE_AUTH_LEVEL_DENIED'],
    '  -> audited as a denial'
);
ok( !approved($res), '  -> not approved' );
( $status, $json ) = exchange( 'rp_mfa', $init );
is( $json->{error}, 'authorization_pending', '  -> code still pending' );
count(4);

clean_sessions();
done_testing();

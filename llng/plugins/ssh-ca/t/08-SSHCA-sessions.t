use warnings;
use Test::More;
use strict;
use IO::String;
use JSON;
use File::Temp qw(tempdir);

BEGIN {
    require 't/test-lib.pm';
}

# A certificate that is issued must stay revocable: its serial is either in the
# record of its key or in the KRL. $req->userData is the copy an SSO session
# took at login, so a decision based on it misses what the user's other
# sessions did since (GHSA-m94h-w72v-7h85).

system("which ssh-keygen >/dev/null 2>&1") == 0
  or plan skip_all => "ssh-keygen not available";
system("which openssl >/dev/null 2>&1") == 0
  or plan skip_all => "openssl not available";

my $debug = 'error';

# --- CA keypair --------------------------------------------------------------
my ( $ca_private_key, $ca_public_key );
{
    my $d = tempdir( CLEANUP => 1 );
    system(
"openssl genrsa 2048 2>/dev/null | openssl rsa -traditional -out $d/ca.key 2>/dev/null"
    ) == 0
      or plan skip_all => "openssl key generation failed";
    system("openssl rsa -in $d/ca.key -pubout -out $d/ca.pub 2>/dev/null") == 0
      or plan skip_all => "openssl pubkey extraction failed";
    local $/;
    open my $fh, '<', "$d/ca.key" or die;
    $ca_private_key = <$fh>;
    close $fh;
    open $fh, '<', "$d/ca.pub" or die;
    $ca_public_key = <$fh>;
    close $fh;
}

# --- user keys ---------------------------------------------------------------
my @pub;
{
    my $d = tempdir( CLEANUP => 1 );
    for my $i ( 0 .. 2 ) {
        system("ssh-keygen -t ed25519 -f $d/k$i -N '' -q -C user$i") == 0
          or plan skip_all => "ssh-keygen key generation failed";
        open my $fh, '<', "$d/k$i.pub" or die;
        my $l = <$fh>;
        close $fh;
        chomp $l;
        push @pub, $l;
    }
}

my $portal = LLNG::Manager::Test->new( {
        ini => {
            logLevel       => $debug,
            domain         => 'example.com',
            portal         => 'http://auth.example.com/',
            authentication => 'Demo',
            userDB         => 'Same',
            customPlugins  => '::Plugins::SSHCA',
            sshCaKeyRef    => 'sshca',
            keys           => {
                sshca => {
                    keyPrivate => $ca_private_key,
                    keyPublic  => $ca_public_key,
                },
            },
            sshCaKrlPath          => tempdir( CLEANUP => 1 ) . '/krl',
            sshCaCertMaxValidity  => 30,
            sshCaPrincipalSources => '$uid',
            sshCaAdminRule        => q{$uid eq "rtyler"},
            sshCaSignMaxPerHour   => 100,
            sshCaMaxCertsPerUser  => 2,
        }
    }
);
my $conf   = $portal->p->conf;
my $plugin = $portal->p->loadedModules->{'Lemonldap::NG::Portal::Plugins::SSHCA'};
ok( $plugin, 'SSH CA plugin loaded' );


my $krlPath = $conf->{sshCaKrlPath};

sub post {
    my ( $sid, $path, $data ) = @_;
    my $raw = to_json($data);
    return $portal->_post(
        $path,
        IO::String->new($raw),
        cookie => "lemonldap=$sid",
        type   => 'application/json',
        length => length($raw),
    );
}

# Returns the serial, or the HTTP code of the refusal
sub sign {
    my ( $sid, $n, $label ) = @_;
    my $res = post( $sid, '/ssh/sign',
        { public_key => $pub[$n], label => $label // "k$n" } );
    return $res->[0] == 200
      ? from_json( $res->[2]->[0] )->{serial}
      : $res->[0];
}

sub inKrl {
    my ($serial) = @_;
    my $out = `ssh-keygen -Q -l -f $krlPath 2>/dev/null`;
    return $out =~ /^serial: \Q$serial\E$/m ? 1 : 0;
}

# The live serials of a user, read from the backend
sub live {
    my ($uid) = @_;
    return sort map { $_->{serial} }
      grep { !$_->{superseded_at} and !$_->{revoked_at} }
      @{ $plugin->_certsFromData( $portal->p->getPersistentSession($uid)->data )
      };
}

system("ssh-keygen -Q -l -f $krlPath >/dev/null 2>&1") == 0
  or plan skip_all => "ssh-keygen -Q -l not supported";

# 1. The same key signed from two sessions, both opened before the first
# signature
{
    my ( $x, $y ) = map { $portal->login('dwho') } 1 .. 2;
    my $s1 = sign( $x, 0 );
    ok( !inKrl($s1), 'session X: signed' );
    my $s2 = sign( $y, 0 );
    ok( inKrl($s1),  'session Y signs the same key: first serial revoked' );
    ok( !inKrl($s2), '  -> not the second' );
    is_deeply( [ live('dwho') ], [$s2], '  -> which is the live one' );
    ok( ( grep { $_ eq $s1 } $plugin->_krlSerialsFromData(
                $portal->p->getPersistentSession('dwho')->data ) ),
        '  -> the KRL rebuild finds the first' );

    # X still holds s1 in its own copy
    my $res = post( $x, '/ssh/myrevoke', { serial => $s1 } );
    is( $res->[0], 400, 'session X revokes the first serial: refused' );
    is_deeply( [ live('dwho') ],
        [$s2], '  -> the record of the second is not overwritten' );

    my $list = expectJSON(
        $portal->_get(
            '/ssh/mycerts',
            cookie => "lemonldap=$x",
            accept => 'application/json',
        )
    )->{certificates};
    ok( ( grep { $_->{serial} eq $s2 and $_->{status} eq 'active' } @$list ),
        'session X lists the certificate signed in Y' );
    is( post( $x, '/ssh/myrevoke', { serial => $s2 } )->[0],
        200, '  -> and can revoke it' );
    ok( inKrl($s2), '  -> second serial in the KRL' );
}

# 2. Labels and quota see the other sessions too
{
    my ( $x, $y ) = map { $portal->login('rtyler') } 1 .. 2;
    sign( $x, 0 );
    is( sign( $y, 1, 'k0' ), 409, 'label used in another session: refused' );
    sign( $x, 1 );
    is( sign( $y, 2 ), 409, 'quota reached in another session: refused' );
}

# 3. A signature stored while another one is being made: run the second one
# from inside the signer
{
    my $sid = $portal->login('french');
    my ( $inner, $nested );
    no warnings 'redefine';
    my $orig = \&Lemonldap::NG::Portal::Plugins::SSHCA::_signSshKey;
    local *Lemonldap::NG::Portal::Plugins::SSHCA::_signSshKey = sub {
        unless ( $nested++ ) { $inner = sign( $sid, 0 ) }
        return $orig->(@_);
    };
    my $outer = sign( $sid, 0 );
    ok( inKrl($inner), 'overlapping signatures: overwritten serial revoked' );
    is_deeply( [ live('french') ], [$outer], '  -> the other one is live' );
}

# 4. Really parallel ones: every serial is live or revoked, never lost
{
    require POSIX;
    my $sid = $portal->login('french');
    my $dir = tempdir( CLEANUP => 1 );
    my @pids;
    for my $i ( 1 .. 16 ) {
        my $pid = fork();
        die "fork failed: $!" unless defined $pid;
        unless ($pid) {

            # Listing must not write an older copy of the session back
            if ( $i > 8 ) {
                $portal->_get(
                    '/ssh/mycerts',
                    cookie => "lemonldap=$sid",
                    accept => 'application/json',
                ) for 1 .. 10;
                POSIX::_exit(0);
            }
            my $s = sign( $sid, 1 );
            open my $fh, '>', "$dir/$i" or POSIX::_exit(1);
            print $fh $s;
            close $fh;
            POSIX::_exit(0);
        }
        push @pids, $pid;
    }
    waitpid( $_, 0 ) for @pids;
    my @serials = map { local ( @ARGV, $/ ) = "$dir/$_"; <> } 1 .. 8;
    is( scalar( grep { ( $_ // '' ) =~ /^\d{10,}$/ } @serials ),
        8, '8 parallel signatures' );
    my %live = map { $_ => 1 } live('french');
    is_deeply( [ grep { !$live{$_} and !inKrl($_) } @serials ],
        [], '  -> no serial is lost' );
    is( scalar( grep { $live{$_} } @serials ), 1, '  -> only one is live' );
}

# 5. A record that is not in the backend after the write
{
    my $sid = $portal->login('rtyler');
    post( $sid, '/ssh/myrevoke', { serial => $_ } ) for live('rtyler');

    my ( $lost, $serial, $body ) = (1);
    no warnings 'redefine';
    my $pclass = ref $portal->p;
    my $write  = $pclass->can('updatePersistentSession');
    my $signer = \&Lemonldap::NG::Portal::Plugins::SSHCA::_signSshKey;
    no strict 'refs';
    local *{"${pclass}::updatePersistentSession"} = sub {
        my ( $self, $req, $infos ) = @_;
        return $write->(@_)
          unless grep { /^_sshCert::/ } keys %$infos and $lost-- > 0;
        return;
    };
    local *Lemonldap::NG::Portal::Plugins::SSHCA::_signSshKey = sub {
        my $r = $signer->(@_);
        $serial = $r->{serial};
        return $r;
    };

    is_deeply( [ sign( $sid, 0 ) ], [ live('rtyler') ],
        'record lost once: written again' );

    $lost = 99;
    my $before = [ live('rtyler') ];
    my $res    = post( $sid, '/ssh/sign',
        { public_key => $pub[1], label => 'lost' } );
    is( $res->[0], 503, 'record never written: refused' );
    unlike( $res->[2]->[0], qr/cert-v01/, '  -> certificate not delivered' );
    ok( inKrl($serial), '  -> and revoked' );
    is_deeply( [ live('rtyler') ], $before, '  -> other records unchanged' );
}

# 6. Another node, which does not share the lock, signs the same key between
# our write and our check
{
    my $sid = $portal->login('msmith');
    my ( $done, $other );
    no warnings 'redefine';
    my $pclass = ref $portal->p;
    my $write  = $pclass->can('updatePersistentSession');
    no strict 'refs';
    local *{"${pclass}::updatePersistentSession"} = sub {
        my ( $self, $req, $infos ) = @_;
        my @r = $write->(@_);
        my ($key) = grep { /^_sshCert::/ and $infos->{$_} } keys %$infos;
        if ( $key and !$done++ ) {
            $other = 4242;
            $portal->p->getPersistentSession('msmith')->update( {
                    $key => to_json( {
                            %{ from_json( $infos->{$key} ) }, serial => $other
                        }
                    )
                }
            );
        }
        return @r;
    };
    my $s = sign( $sid, 0 );
    ok( inKrl($other), 'same key signed by another node: revoked' );
    is_deeply( [ live('msmith') ], [$s], '  -> only ours is live' );
}

# 7. Backend unreadable: no decision from the login-time copy
{
    my $sid = $portal->login('dwho');
    no warnings 'redefine';
    local *Lemonldap::NG::Portal::Plugins::SSHCA::_liveData = sub { undef };
    is( sign( $sid, 0 ), 503, 'storage unreadable: /ssh/sign refused' );
    is( post( $sid, '/ssh/myrevoke', { serial => '1' } )->[0],
        503, '  -> /ssh/myrevoke too' );
}

clean_sessions();
done_testing();

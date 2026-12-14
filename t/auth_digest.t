#!/usr/bin/perl

# Tests for nginx-http-auth-digest.

###############################################################################

use warnings;
use strict;

use Test::More;
use Digest::MD5 qw/md5_hex/;
use Digest::SHA qw/sha256_hex/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(21);

my $realm = 'restricted area';
my $user  = 'alice';
my $pass  = 'secret';

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /open.txt {
            root %%TESTDIR%%/html;
        }

        location / {
            root %%TESTDIR%%/html;
            auth_digest_user_file %%TESTDIR%%/htdigest;
            auth_digest "restricted area";
        }

        location /sha/ {
            alias %%TESTDIR%%/html/;
            auth_digest_user_file %%TESTDIR%%/htdigest;
            auth_digest "restricted area";
            auth_digest_algorithm SHA-256;
        }

        location /both/ {
            alias %%TESTDIR%%/html/;
            auth_digest_user_file %%TESTDIR%%/htdigest;
            auth_digest "restricted area";
            auth_digest_algorithm SHA-256 MD5;
        }
    }
}

EOF

mkdir $t->testdir() . "/html";
$t->write_file('html/open.txt', 'open');
$t->write_file('html/secret.txt', 'top secret');

# htdigest lines: user:realm:H(user:realm:password).  32 hex characters are
# an MD5 HA1, 64 a SHA-256 one; alice has both, bob only MD5.
my $ha1file = md5_hex("$user:$realm:$pass");
my $ha1sha  = sha256_hex("$user:$realm:$pass");
my $ha1bob  = md5_hex("bob:$realm:hunter2");
$t->write_file('htdigest', "$user:$realm:$ha1file\n"
	. "$user:$realm:$ha1sha\n"
	. "bob:$realm:$ha1bob\n");

$t->run();

###############################################################################

# an unprotected location needs no credentials
like(http_get('/open.txt'), qr!^HTTP/\S+ 200!m, 'unprotected location served');

# the protected location challenges
my $c = http_get('/secret.txt');
like($c, qr!^HTTP/\S+ 401!m, 'protected location returns 401');

my ($wa) = $c =~ /WWW-Authenticate:\s*(.+)/i;
$wa = '' unless defined $wa;
like($wa, qr/^Digest/i,                    'challenge is Digest');
like($wa, qr/realm="\Q$realm\E"/,          'challenge carries the realm');
like($wa, qr/qop="auth"/,                  'challenge offers qop=auth');
like($wa, qr/algorithm="MD5"/,             'challenge is algorithm MD5');
like($wa, qr/nonce="[^"]+"/,               'challenge carries a nonce');

# build and send a full qop=auth digest response
sub digest_get {
	my ($uri, $password) = @_;
	my $ch = http_get($uri);
	my ($realm_s) = $ch =~ /realm="([^"]+)"/;
	my ($nonce)   = $ch =~ /nonce="([^"]+)"/;
	my ($qop)     = $ch =~ /qop="([^"]+)"/;
	my $nc     = '00000001';
	my $cnonce = '0a4f113b';
	my $ha1 = md5_hex("$user:$realm_s:$password");
	my $ha2 = md5_hex("GET:$uri");
	my $resp = md5_hex("$ha1:$nonce:$nc:$cnonce:$qop:$ha2");
	my $auth = "Digest username=\"$user\", realm=\"$realm_s\", "
		. "nonce=\"$nonce\", uri=\"$uri\", qop=$qop, nc=$nc, "
		. "cnonce=\"$cnonce\", response=\"$resp\"";
	return http(<<"REQ");
GET $uri HTTP/1.0
Host: localhost
Authorization: $auth

REQ
}

my $good = digest_get('/secret.txt', $pass);
like($good, qr!^HTTP/\S+ 200!m, 'correct digest login is let in');
like($good, qr/top secret/,     'authenticated body is returned');

my $bad = digest_get('/secret.txt', 'wrongpass');
like($bad, qr!^HTTP/\S+ 401!m, 'wrong password is refused');

###############################################################################

# RFC 7616.  $hash is the algorithm the response is computed with, $param
# what the client claims in "algorithm=" (undef leaves the parameter out,
# which RFC 7616 reads as MD5).  Returns the response and the rspauth the
# server has to send back for it.
my %H = ('MD5' => \&md5_hex, 'SHA-256' => \&sha256_hex);

sub digest_alg {
	my ($uri, $who, $password, $hash, $param) = @_;
	my $h = $H{$hash};
	my $ch = http_get($uri);
	my ($nonce) = $ch =~ /nonce="([^"]+)"/;
	my $nc     = '00000001';
	my $cnonce = '0a4f113b';
	my $ha1 = $h->("$who:$realm:$password");
	my $resp = $h->("$ha1:$nonce:$nc:$cnonce:auth:" . $h->("GET:$uri"));
	my $rsp  = $h->("$ha1:$nonce:$nc:$cnonce:auth:" . $h->(":$uri"));
	my $auth = "Digest username=\"$who\", realm=\"$realm\", "
		. "nonce=\"$nonce\", uri=\"$uri\", qop=auth, nc=$nc, "
		. "cnonce=\"$cnonce\", response=\"$resp\"";
	$auth .= ", algorithm=$param" if defined $param;
	my $r = http(<<"REQ");
GET $uri HTTP/1.0
Host: localhost
Authorization: $auth

REQ
	return ($r, $rsp);
}

# one challenge per offered algorithm, in order, sharing one nonce
my $both = http_get('/both/secret.txt');
my @wa = $both =~ /^WWW-Authenticate:\s*(.+?)\r?$/mig;
my @algs = map { /algorithm="([^"]+)"/ ? $1 : '' } @wa;
is("@algs", 'SHA-256 MD5', 'both: SHA-256 offered first, then MD5');
my @nonces = map { /nonce="([^"]+)"/ ? $1 : '' } @wa;
ok(@nonces == 2 && $nonces[0] eq $nonces[1], 'both: the challenges share the nonce');

my @wamd5 = http_get('/secret.txt') =~ /^WWW-Authenticate:/mig;
is(scalar @wamd5, 1, 'without auth_digest_algorithm a single MD5 challenge');

my ($r, $rsp) = digest_alg('/both/secret.txt', $user, $pass, 'SHA-256', 'SHA-256');
like($r, qr!^HTTP/\S+ 200!m, 'both: SHA-256 login is let in');
like($r, qr/^Authentication-Info:.*rspauth="\Q$rsp\E"/mi,
	'both: rspauth is computed with SHA-256');

($r) = digest_alg('/sha/secret.txt', $user, $pass, 'SHA-256', 'SHA-256');
like($r, qr!^HTTP/\S+ 200!m, 'sha: SHA-256 login is let in');

($r) = digest_alg('/sha/secret.txt', $user, $pass, 'MD5', undef);
like($r, qr!^HTTP/\S+ 401!m, 'sha: a correct MD5 answer without algorithm is refused');

($r) = digest_alg('/sha/secret.txt', $user, $pass, 'MD5', 'MD5');
like($r, qr!^HTTP/\S+ 401!m, 'sha: a correct MD5 answer with algorithm=MD5 is refused');

($r) = digest_alg('/sha/secret.txt', 'bob', 'hunter2', 'SHA-256', 'SHA-256');
like($r, qr!^HTTP/\S+ 401!m, 'sha: a user with an MD5 line only is refused');

($r) = digest_alg('/both/secret.txt', $user, $pass, 'SHA-256', 'SHA-512-256');
like($r, qr!^HTTP/\S+ 401!m, 'both: an algorithm not offered is refused');

($r, $rsp) = digest_alg('/secret.txt', $user, $pass, 'MD5', 'MD5');
like($r, qr/^Authentication-Info:.*rspauth="\Q$rsp\E"/mi,
	'md5: rspauth is still computed with MD5');

###############################################################################

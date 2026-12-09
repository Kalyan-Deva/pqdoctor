# Fingerprint-lab TLS server on Perl's Net::SSLeay (Strawberry Perl links OpenSSL 3.6.1 here).
# usage: perl perl-tls-server.pl <port> <groups|default> <certDir>
# `groups` is a colon-separated OpenSSL group list (SSL_CTX_set1_groups_list, as nginx/Apache use).
use strict;
use warnings;
use IO::Socket::IP;
use IO::Socket::SSL;
use Net::SSLeay;

my ($port, $groups, $dir) = @ARGV;
my $srv = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => $port, Listen => 64, ReuseAddr => 1) or die "listen: $!";
$| = 1;
print "READY openssl=", (split ' ', Net::SSLeay::SSLeay_version(0))[1], "\n";
while (my $c = $srv->accept) {
    # One connection at a time is fine: a failed handshake returns at once, and the timeout
    # bounds a client that goes quiet.
    my %o = (SSL_server => 1, SSL_cert_file => "$dir/cert.pem", SSL_key_file => "$dir/key.pem", SSL_version => 'SSLv23:!SSLv3:!TLSv1:!TLSv1_1', Timeout => 5);
    $o{SSL_ecdh_curve} = $groups if $groups ne 'default';
    if (IO::Socket::SSL->start_SSL($c, %o)) {
        print $c "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    }
    close $c;
}

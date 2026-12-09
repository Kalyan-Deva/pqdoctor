# Apply-lab TLS server on Perl's Net::SSLeay (OpenSSL 3.6.1 with Strawberry Perl) that takes its
# groups from an nginx-style config file, re-read on every connection — so "reload" is instant
# and the apply flow's re-check sees exactly what the file says.
# usage: perl conf-tls-server.pl <port> <nginx.conf> <certDir>
use strict;
use warnings;
use IO::Socket::IP;
use IO::Socket::SSL;

my ($port, $conf, $dir) = @ARGV;
my $srv = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => $port, Listen => 64, ReuseAddr => 1) or die "listen: $!";
$| = 1;
print "READY\n";

sub groups {
    open(my $fh, '<', $conf) or return undef;
    local $/;
    my $text = <$fh>;
    close $fh;
    return $text =~ /^\s*ssl_ecdh_curve\s+([^;]+);/m ? $1 : undef;
}

while (my $c = $srv->accept) {
    my %o = (SSL_server => 1, SSL_cert_file => "$dir/cert.pem", SSL_key_file => "$dir/key.pem", SSL_version => 'SSLv23:!SSLv3:!TLSv1:!TLSv1_1', Timeout => 5);
    my $g = groups();
    $o{SSL_ecdh_curve} = $g if defined $g;
    if (IO::Socket::SSL->start_SSL($c, %o)) {
        print $c "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    }
    close $c;
}

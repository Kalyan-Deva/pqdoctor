# The apply lab's `nginx -t` on OpenSSL 3.6 (Perl Net::SSLeay): does every group in the config's
# ssl_ecdh_curve exist in this TLS library? Exit 0 if so, 1 with nginx's style of message if not.
# usage: perl conf-check.pl <nginx.conf>
use strict;
use warnings;
use Net::SSLeay;

Net::SSLeay::initialize();
my $conf = shift;
open(my $fh, '<', $conf) or die "nginx: [emerg] open() \"$conf\" failed\n";
local $/;
my $text = <$fh>;
my ($g) = $text =~ /^\s*ssl_ecdh_curve\s+([^;]+);/m;
exit 0 unless defined $g;
my $ctx = Net::SSLeay::CTX_new() or die "no ctx\n";
if (!Net::SSLeay::CTX_set1_groups_list($ctx, $g)) {
    print STDERR "nginx: [emerg] SSL_CTX_set1_curves_list(\"$g\") failed\n";
    exit 1;
}
print "nginx: configuration file $conf test is successful\n";
exit 0;

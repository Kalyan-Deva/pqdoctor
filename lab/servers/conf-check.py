# The apply lab's `nginx -t` on OpenSSL 3.0 (Python's ssl): does every group in the config's
# ssl_ecdh_curve exist in this TLS library? Like nginx built against OpenSSL 3.0, it rejects
# X25519MLKEM768. usage: python conf-check.py <nginx.conf>
import re
import ssl
import sys

text = open(sys.argv[1], encoding="utf8").read()
m = re.search(r"^\s*ssl_ecdh_curve\s+([^;]+);", text, re.M)
if not m:
    sys.exit(0)
names = {"P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1"}
for g in m.group(1).split(":"):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.set_ecdh_curve(names.get(g, g))
    except ValueError:
        print(f'nginx: [emerg] SSL_CTX_set1_curves_list("{m.group(1)}") failed (OpenSSL {ssl.OPENSSL_VERSION.split()[1]}: unknown group {g})', file=sys.stderr)
        sys.exit(1)
print(f"nginx: configuration file {sys.argv[1]} test is successful")

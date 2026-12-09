# Fingerprint-lab TLS server on Python's ssl module (whatever OpenSSL Python links: 3.0.18 here).
# usage: python py-tls-server.py <port> <curve|default> <certDir>
# Python only exposes set_ecdh_curve (one curve), so a pinned case here is a single group.
import socket
import ssl
import sys
import threading

port, curve, cert_dir = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(f"{cert_dir}/cert.pem", f"{cert_dir}/key.pem")
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
if curve != "default":
    ctx.set_ecdh_curve(curve)

srv = socket.create_server(("127.0.0.1", port))


def handle(conn):
    conn.settimeout(10)
    try:
        with ctx.wrap_socket(conn, server_side=True) as s:
            s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    except Exception:
        pass
    finally:
        conn.close()


print(f"READY openssl={ssl.OPENSSL_VERSION.split()[1]}", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()

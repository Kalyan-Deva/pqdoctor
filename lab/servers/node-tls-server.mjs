// Fix-lab TLS server on Node's bundled OpenSSL (3.5+).
// usage: node node-tls-server.mjs <port> <groups|default> <maxVersion|default> <certDir> [mldsa]
// `mldsa` adds certDir/mldsa-cert.pem + mldsa-key.pem (from mldsa-cert.mjs) as a second certificate.
// `groups` goes to ecdhCurve, i.e. SSL_CTX_set1_groups_list — the same call nginx's
// ssl_ecdh_curve and Apache's `SSLOpenSSLConfCmd Groups` make, so the strings are interchangeable.
import tls from "node:tls";
import fs from "node:fs";

const [port, groups, maxVersion, certDir, extra] = process.argv.slice(2);
const opts = {
  key: [fs.readFileSync(`${certDir}/key.pem`)],
  cert: [fs.readFileSync(`${certDir}/cert.pem`)],
  minVersion: "TLSv1.2",
};
// Dual certificates: OpenSSL keeps one per key type and picks by the client's signature_algorithms.
if (extra === "mldsa") {
  opts.key.push(fs.readFileSync(`${certDir}/mldsa-key.pem`));
  opts.cert.push(fs.readFileSync(`${certDir}/mldsa-cert.pem`));
}
if (groups !== "default") opts.ecdhCurve = groups;
if (maxVersion !== "default") opts.maxVersion = maxVersion;

const server = tls.createServer(opts, (socket) => socket.end("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
server.on("tlsClientError", () => {});
// LAB_BIND=::1 serves IPv6 loopback instead (the every-address cases).
server.listen(Number(port), process.env.LAB_BIND || "127.0.0.1", () => console.log(`READY openssl=${process.versions.openssl}`));

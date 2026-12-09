// A self-signed ML-DSA-44 certificate for the fix lab, built by hand: Node 24 (OpenSSL 3.5) can
// make and use ML-DSA keys but has no certificate builder, and the OpenSSL CLI here is older.
// usage: node mldsa-cert.mjs <outDir> [commonName]   → <outDir>/mldsa-key.pem, mldsa-cert.pem
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const [outDir, cn = "localhost"] = process.argv.slice(2);
if (!outDir) throw new Error("usage: node mldsa-cert.mjs <outDir> [commonName]");

const len = (n) => (n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...p) => tlv(0x30, ...p);
const oid = (dotted) => {
  const [a, b, ...rest] = dotted.split(".").map(Number);
  const out = [40 * a + b];
  for (const n of rest) {
    const groups = [];
    let v = n;
    do groups.unshift(v & 0x7f), (v >>= 7);
    while (v > 0);
    groups.forEach((g, i) => out.push(i < groups.length - 1 ? g | 0x80 : g));
  }
  return tlv(0x06, Buffer.from(out));
};
const utf8 = (s) => tlv(0x0c, Buffer.from(s, "utf8"));
const utc = (d) => tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"));
const name = (s) => seq(tlv(0x31, seq(oid("2.5.4.3"), utf8(s))));

const ID_ML_DSA_44 = "2.16.840.1.101.3.4.3.17"; // FIPS 204 / NIST CSOR
const { publicKey, privateKey } = crypto.generateKeyPairSync("ml-dsa-44");
const spki = publicKey.export({ type: "spki", format: "der" });
const now = new Date();
const san = seq(oid("2.5.29.17"), tlv(0x04, seq(tlv(0x82, Buffer.from(cn)))));
const tbs = seq(
  tlv(0xa0, tlv(0x02, Buffer.from([2]))), // v3
  tlv(0x02, crypto.randomBytes(8).fill(0x01, 0, 1)), // positive serial
  seq(oid(ID_ML_DSA_44)),
  name(cn),
  seq(utc(new Date(now.getTime() - 3600_000)), utc(new Date(now.getTime() + 30 * 86400_000))),
  name(cn),
  spki,
  tlv(0xa3, seq(san)),
);
const sig = crypto.sign(null, tbs, privateKey);
const der = seq(tbs, seq(oid(ID_ML_DSA_44)), tlv(0x03, Buffer.from([0]), sig));
const cert = new crypto.X509Certificate(der); // throws if the DER is malformed
if (!cert.verify(publicKey)) throw new Error("self-signature doesn't verify");

const pem = (label, b) => `-----BEGIN ${label}-----\n${b.toString("base64").match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, "mldsa-cert.pem"), pem("CERTIFICATE", der));
fs.writeFileSync(path.join(outDir, "mldsa-key.pem"), privateKey.export({ type: "pkcs8", format: "pem" }));
console.log(`ML-DSA-44 certificate for ${cn}: ${der.length} bytes (signature ${sig.length}, public key ${spki.length})`);

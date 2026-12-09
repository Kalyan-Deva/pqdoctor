// Fix-lab mail server on Node's bundled OpenSSL (3.5+): a plaintext greeting, the protocol's
// STARTTLS exchange, then TLS with the given groups (ecdhCurve → SSL_CTX_set1_groups_list, the
// call Postfix, Dovecot and Exim make with their curve lists).
// usage: node node-starttls-server.mjs <port> <smtp|imap|pop3> <groups|default> <certDir> [nostarttls]
import net from "node:net";
import tls from "node:tls";
import fs from "node:fs";

const [port, proto, groups, certDir, extra] = process.argv.slice(2);
const offer = extra !== "nostarttls";
const ctx = tls.createSecureContext({
  key: fs.readFileSync(`${certDir}/key.pem`),
  cert: fs.readFileSync(`${certDir}/cert.pem`),
  minVersion: "TLSv1.2",
  ...(groups !== "default" ? { ecdhCurve: groups } : {}),
});

function upgrade(socket) {
  socket.removeAllListeners("data");
  const secure = new tls.TLSSocket(socket, { isServer: true, secureContext: ctx });
  secure.on("error", () => {});
  secure.on("secure", () => secure.end());
}

const server = net.createServer((socket) => {
  socket.on("error", () => {});
  let buf = "";
  const say = (s) => socket.write(s + "\r\n");
  if (proto === "smtp") say("220 mx.lab.test ESMTP Postfix (lab)");
  if (proto === "imap") say("* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot (lab) ready.");
  if (proto === "pop3") say("+OK Dovecot (lab) ready.");
  socket.on("data", (d) => {
    buf += d.toString("latin1");
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, "");
      buf = buf.slice(i + 1);
      if (proto === "smtp") {
        if (/^EHLO /i.test(line)) say(offer ? "250-mx.lab.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME" : "250-mx.lab.test\r\n250 8BITMIME");
        else if (/^STARTTLS$/i.test(line) && offer) return say("220 2.0.0 Ready to start TLS"), upgrade(socket);
        else say("502 5.5.2 Error: command not recognized");
      } else if (proto === "imap") {
        const [tag, cmd] = line.split(" ");
        if (/^STARTTLS$/i.test(cmd ?? "") && offer) return say(`${tag} OK Begin TLS negotiation now.`), upgrade(socket);
        say(`${tag} BAD Unknown command`);
      } else {
        if (/^STLS$/i.test(line) && offer) return say("+OK Begin TLS negotiation"), upgrade(socket);
        say("-ERR Unknown command");
      }
    }
  });
});
server.listen(Number(port), "127.0.0.1", () => console.log(`READY openssl=${process.versions.openssl}`));

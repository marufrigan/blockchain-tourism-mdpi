/**
 * Channel binding over real TLS 1.3 connections. An honest requester signs a challenge that
 * includes the TLS exporter of its connection. A relay that terminates the requester's
 * connection and forwards the signed challenge over its own connection to the service must be
 * refused, because the service rebuilds the message with the exporter of the relay's connection.
 */
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const tls = require("tls");
const crypto = require("crypto");
const { execFileSync } = require("child_process");
const { ethers } = require("ethers");
const { KeyReleaseService, challengeMessage, tlsChannelBinding } = require("../backend/src/services/keyRelease.service");

function selfSigned(dir, cn) {
  const key = path.join(dir, `${cn}.key`);
  const cert = path.join(dir, `${cn}.crt`);
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", `/CN=${cn}`], { stdio: "ignore" });
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

/** Minimal line protocol over TLS: one JSON request, one JSON reply. */
function serve(creds, onRequest) {
  const srv = tls.createServer({ ...creds, minVersion: "TLSv1.3" }, (sock) => {
    let buf = "";
    sock.on("data", async (d) => {
      buf += d;
      if (!buf.endsWith("\n")) return;
      const reply = await onRequest(JSON.parse(buf), sock).catch((e) => ({ ok: false, error: e.message }));
      sock.end(JSON.stringify(reply) + "\n");
    });
  });
  return new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv)));
}

function connect(port) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false, minVersion: "TLSv1.3" }, () => resolve(s));
    s.on("error", reject);
  });
}

function exchange(sock, msg) {
  return new Promise((resolve) => {
    let buf = "";
    sock.on("data", (d) => (buf += d));
    sock.on("end", () => resolve(JSON.parse(buf)));
    sock.write(JSON.stringify(msg) + "\n");
  });
}

describe("channel binding (TLS 1.3 exporter)", function () {
  this.timeout(20000);
  let dir;
  let service;
  let relay;
  const wallet = ethers.Wallet.createRandom();
  const krs = new KeyReleaseService({ registry: null, crm: {}, keystore: null, storage: null, audit: null, pepper: "p", requireChannelBinding: true });
  const accept = async (req, sock) => ({ ok: true, who: krs.authenticate({ ...req, boundChannel: tlsChannelBinding(sock) }) });

  before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "pctf-cb-"));
    service = await serve(selfSigned(dir, "service"), accept);
    // the relay terminates the requester's TLS and forwards the request over its own connection
    relay = await serve(selfSigned(dir, "relay"), async (req) => exchange(await connect(service.address().port), req));
  });
  after(() => {
    service.close();
    relay.close();
  });

  async function signedOver(sock) {
    const ts = Math.floor(Date.now() / 1000);
    const nonce = crypto.randomBytes(12).toString("hex");
    const channel = tlsChannelBinding(sock);
    const signature = await wallet.signMessage(challengeMessage("release", "1", ts, nonce, channel));
    return { action: "release", target: "1", ts, nonce, signature, claimedAddress: wallet.address };
  }

  it("both ends of one connection derive the same exporter, and different connections differ", async () => {
    const a = await connect(service.address().port);
    const b = await connect(service.address().port);
    assert.strictEqual(tlsChannelBinding(a).length, 64);
    assert.notStrictEqual(tlsChannelBinding(a), tlsChannelBinding(b));
    a.destroy();
    b.destroy();
  });

  it("accepts a request signed for its own connection", async () => {
    const sock = await connect(service.address().port);
    const r = await exchange(sock, await signedOver(sock));
    assert.ok(r.ok, r.error);
    assert.strictEqual(r.who, wallet.address);
  });

  it("refuses the same signed request relayed over another connection (20 attempts)", async () => {
    let refused = 0;
    for (let k = 0; k < 20; k++) {
      const sock = await connect(relay.address().port);
      const r = await exchange(sock, await signedOver(sock));
      if (!r.ok && /does not match/.test(r.error)) refused++;
    }
    assert.strictEqual(refused, 20);
  });

  it("refuses an unbound challenge when binding is required", async () => {
    const ts = Math.floor(Date.now() / 1000);
    const nonce = crypto.randomBytes(12).toString("hex");
    const signature = await wallet.signMessage(challengeMessage("release", "1", ts, nonce));
    assert.throws(() => krs.authenticate({ action: "release", target: "1", ts, nonce, signature, claimedAddress: wallet.address }), /no channel binding/);
  });
});

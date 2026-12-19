/**
 * Threshold variant of the key-release service (Section 3.2).
 *
 * Each data key k_i is split with Shamir secret sharing (t-of-n, byte-wise over GF(2^8)) and
 * share j is wrapped under the key-encryption key of server j only. No server holds a key that
 * opens a record on its own. A requester signs one challenge per server; the challenge names
 * the server ("release:<serverId>"), so a server cannot replay a request it received to another
 * server and collect a second share. Each server runs the unchanged decision rule delta_KR
 * (KeyReleaseService.decide) at its own head block and returns only its share. The requester
 * combines t shares, checks the ciphertext against the on-chain digest and decrypts.
 *
 * Erasure: a record becomes unreadable once n - t + 1 servers have destroyed their share.
 * Pseudonyms: the HMAC pepper is not shared in this prototype; a distributed PRF would be
 * needed to remove that trust as well.
 */
const crypto = require("crypto");
const { KeyReleaseService } = require("./keyRelease.service");
const { decryptPayload, sha256Hex } = require("../utils/crypto");

// ---------------------------------------------------------------- GF(2^8), polynomial 0x11b
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x &= 0xff;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();
const mul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
const div = (a, b) => {
  if (b === 0) throw new Error("division by zero");
  return a === 0 ? 0 : EXP[(LOG[a] + 255 - LOG[b]) % 255];
};

/** Split a secret into n shares, any t of which recover it. Share x-coordinates are 1..n. */
function split(secret, n, t) {
  if (!(t >= 1 && t <= n && n <= 255)) throw new Error("bad threshold parameters");
  const shares = Array.from({ length: n }, (_, j) => ({ x: j + 1, y: Buffer.alloc(secret.length) }));
  for (let b = 0; b < secret.length; b++) {
    const coeff = crypto.randomBytes(t - 1);
    for (const s of shares) {
      let acc = 0;
      for (let c = t - 2; c >= 0; c--) acc = mul(acc ^ coeff[c], s.x);
      // Horner: f(x) = secret + c0 x + ... ; evaluated as ((c_{t-2} x + c_{t-3}) x + ...) x + secret
      s.y[b] = acc ^ secret[b];
    }
  }
  return shares;
}

/** Lagrange interpolation at 0 from t shares {x, y}. */
function combine(shares) {
  const len = shares[0].y.length;
  const out = Buffer.alloc(len);
  for (let i = 0; i < shares.length; i++) {
    let li = 1;
    for (let j = 0; j < shares.length; j++) {
      if (i === j) continue;
      li = mul(li, div(shares[j].x, shares[j].x ^ shares[i].x));
    }
    for (let b = 0; b < len; b++) out[b] ^= mul(shares[i].y[b], li);
  }
  return out;
}

class ThresholdKeyServer extends KeyReleaseService {
  constructor(opts) {
    super(opts);
    this.serverId = String(opts.serverId);
    this.x = Number(opts.x);
    this.available = true;
  }

  /** Same decision rule as the single service; returns this server's share, never the key. */
  async releaseShare(auth) {
    if (!this.available) {
      const e = new Error("server unavailable");
      e.status = 503;
      throw e;
    }
    const { who, role, rec, k, blockTag, recordId } = await this.decide(auth, `release:${this.serverId}`);
    this.audit.append({ decision: "GRANT", who, role: Number(role), recordId: String(recordId), block: blockTag, share: this.x });
    return { x: this.x, y: k.dek, digest: rec.contentDigest, scheme: rec.storageScheme, block: blockTag };
  }
}

/** Provision one record: split the data key and store share j at server j. */
function provision(servers, t, digest, dek, meta) {
  const shares = split(dek, servers.length, t);
  servers.forEach((srv, j) => srv.keystore.put(digest, shares[j].y, meta));
}

/**
 * Requester side. `sign(serverId)` must return a fresh signed challenge for that server.
 * Requests go to all servers in parallel; the call resolves as soon as t shares have arrived.
 */
async function thresholdRelease({ servers, t, storage, recordId, sign }) {
  const got = [];
  const errors = [];
  await new Promise((resolve) => {
    let pending = servers.length;
    for (const srv of servers) {
      Promise.resolve()
        .then(async () => srv.releaseShare(await sign(srv.serverId, recordId)))
        .then((r) => got.push(r), (e) => errors.push(e.message))
        .finally(() => {
          pending--;
          if (got.length >= t || pending === 0) resolve();
        });
    }
  });
  if (got.length < t) {
    const e = new Error(`denied: ${got.length} of ${t} shares (${[...new Set(errors)].join("; ")})`);
    e.status = 403;
    throw e;
  }
  const use = got.slice(0, t);
  if (use.some((r) => r.digest.toLowerCase() !== use[0].digest.toLowerCase())) throw new Error("servers disagree on the record digest");
  const ct = await storage.get(use[0].digest, use[0].scheme);
  if (sha256Hex(ct).toLowerCase() !== use[0].digest.toLowerCase()) throw new Error("integrity check failed");
  const dek = combine(use.map(({ x, y }) => ({ x, y })));
  return { payload: decryptPayload(ct, dek), blocks: use.map((r) => r.block), shares: use.map((r) => r.x) };
}

module.exports = { split, combine, ThresholdKeyServer, provision, thresholdRelease };

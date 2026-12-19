/**
 * E22 threshold key release (2-of-3) against the deployed contracts on a local EVM.
 *
 *  A. Differential check: 9 requesters x 12 records (2 types x 3 statuses x expiry) x consent x
 *     shares destroyed at 0, 1 or 2 servers x 4 authentication outcomes = 2,592 cases. The
 *     threshold requester must obtain the payload exactly when delta_KR grants and at most
 *     n - t = 1 share has been destroyed.
 *  B. Cross-server replay: a server forwards a signed challenge addressed to it to another server.
 *  C. Compromise: the full state (KEK and key store) of one server, and then of two servers.
 *  D. Latency: single service against 2-of-3, with all servers up, one slow, one down, two down.
 *  E. Revocation: releases to a health authority before and after its revocation.
 *
 *   node scripts/experiments/threshold.js
 * Writes results/e22_threshold_*.csv and merges key E22 into results/summary.json.
 */
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { ethers } = require("ethers");
const { deploySystem } = require("../../backend/src/lib/contracts");
const { encryptPayload, decryptPayload } = require("../../backend/src/utils/crypto");
const { StorageService } = require("../../backend/src/services/storage.service");
const { KeyStore } = require("../../backend/src/services/keystore.service");
const { AuditLog } = require("../../backend/src/services/audit.service");
const { KeyReleaseService, challengeMessage } = require("../../backend/src/services/keyRelease.service");
const { ThresholdKeyServer, provision, thresholdRelease, combine } = require("../../backend/src/services/threshold.service");
const { stats, writeCsv, mergeSummary, startGanache, ms, now } = require("./lib");

const ROLE = { ADMIN: 0, TOURIST: 1, HOTEL: 2, HEALTH: 3, TOURISM: 4 };
const GRANTS = [[1, 0, 0], [1, 2, 0], [2, 1, 0], [2, 1, 1], [2, 3, 0], [3, 0, 0], [3, 0, 1], [3, 1, 0], [3, 2, 0], [3, 2, 1], [3, 3, 0], [3, 3, 1], [4, 3, 0], [0, 4, 0], [0, 4, 1]];
const rho = (r, d, a) => GRANTS.some(([x, y, z]) => x === r && y === d && z === a);
const seedKey = (s) => ethers.utils.keccak256(ethers.utils.toUtf8Bytes(s));
const NAMES = { admin: "admin", touristOwner: "t-owner", touristOther: "t-other", hotelCreator: "h-creator", hotelOther: "h-other", health: "health", tourism: "tourism", revokedHotel: "h-revoked", unregistered: "nobody" };
const REG = { touristOwner: ROLE.TOURIST, touristOther: ROLE.TOURIST, hotelCreator: ROLE.HOTEL, hotelOther: ROLE.HOTEL, health: ROLE.HEALTH, tourism: ROLE.TOURISM, revokedHotel: ROLE.HOTEL };
const N = 3;
const T = 2;
const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p));
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

(async () => {
  const keys = Object.fromEntries(Object.entries(NAMES).map(([k, s]) => [k, seedKey(s)]));
  const { server, provider } = await startGanache(18830, Object.values(keys));
  const W = Object.fromEntries(Object.entries(keys).map(([k, s]) => [k, new ethers.Wallet(s, provider)]));
  const sys = await deploySystem(W.admin);
  const reg = sys.registry.contract;
  const crm = sys.crm.contract;
  for (const [k, role] of Object.entries(REG)) await (await reg.registerParticipant(W[k].address, role, k)).wait();
  await (await reg.revokeParticipant(W.revokedHotel.address)).wait();

  const storage = new StorageService({ dataDir: tmp("pctf-thr-store-"), mode: "local" });
  let chainNow = (await provider.getBlock("latest")).timestamp;
  const nowFn = () => chainNow;
  const mkServer = (j) => {
    const dir = tmp(`pctf-thr-${j}-`);
    const kek = crypto.randomBytes(32);
    return new ThresholdKeyServer({ serverId: `S${j}`, x: j, registry: reg.connect(provider), crm: crm.connect(provider), keystore: new KeyStore({ dataDir: dir, kek }), storage, audit: new AuditLog({ dataDir: dir }), pepper: "p", nowFn, kek });
  };
  const servers = [1, 2, 3].map(mkServer);
  const sdir = tmp("pctf-thr-single-");
  const single = new KeyReleaseService({ registry: reg.connect(provider), crm: crm.connect(provider), keystore: new KeyStore({ dataDir: sdir, kek: crypto.randomBytes(32) }), storage, audit: new AuditLog({ dataDir: sdir }), pepper: "p", nowFn });

  async function addRecord(dataType, status, expired, owner) {
    const { ciphertext, dek } = encryptPayload({ dataType, status, expired, filler: crypto.randomBytes(160).toString("hex") });
    const put = await storage.put(ciphertext);
    const sp = ethers.utils.hexlify(crypto.randomBytes(32));
    const ttl = expired ? 1 : 0;
    if (dataType === 1) await (await crm.connect(W.hotelCreator).createVenueRecord(sp, ethers.utils.hexlify(crypto.randomBytes(32)), put.digest, 1772409600, 1772413200, ttl, 0)).wait();
    else await (await crm.connect(W.health).recordDiagnosis(sp, put.digest, 1772409600 + 864000, 864000, ttl, 0)).wait();
    const id = (await crm.recordCount()).toNumber();
    if (status !== 0) await (await crm.connect(dataType === 1 ? W.hotelCreator : W.health).updateRecordStatus(id, status)).wait();
    provision(servers, T, put.digest, dek, { owner });
    single.keystore.put(put.digest, dek, { owner });
    return { id, dataType, status, expired, digest: put.digest, dek };
  }

  const sign = (wallet, opts = {}) => async (serverId, recordId) => {
    const ts = opts.stale ? chainNow - 600 : chainNow;
    const nonce = opts.nonces ? opts.nonces[serverId] : crypto.randomBytes(12).toString("hex");
    const sw = opts.forged ? new ethers.Wallet(seedKey("attacker")) : wallet;
    const signature = await sw.signMessage(challengeMessage(`release:${serverId}`, String(recordId), ts, nonce));
    return { target: String(recordId), ts, nonce, signature, claimedAddress: wallet.address };
  };

  // ------------------------------------------------------------------ A. differential check
  log("E22 A differential check");
  const recs = [];
  for (const dataType of [1, 2]) for (const status of [0, 1, 2]) for (const expired of [false, true]) recs.push(await addRecord(dataType, status, expired, W.touristOwner.address));
  await provider.send("evm_increaseTime", [30]);
  await provider.send("evm_mine", []);
  const caseRows = [];
  for (const consent of [true, false]) {
    await (await crm.connect(W.touristOwner).setConsent(consent)).wait();
    chainNow = (await provider.getBlock("latest")).timestamp;
    for (const rec of recs)
      for (const shredded of [0, 1, 2]) {
        for (let j = 0; j < shredded; j++) servers[j].keystore.destroy(rec.digest);
        for (const requester of Object.keys(NAMES))
          for (const auth of ["valid", "forged", "replay", "stale"]) {
            const nonces = Object.fromEntries(servers.map((s) => [s.serverId, crypto.randomBytes(12).toString("hex")]));
            const signer = sign(W[requester], { forged: auth === "forged", stale: auth === "stale", nonces });
            const go = () => thresholdRelease({ servers, t: T, storage, recordId: rec.id, sign: signer });
            if (auth === "replay") await go().catch(() => {});
            const granted = await go().then((r) => Boolean(r && r.payload && r.payload.dataType === rec.dataType), () => false);
            const role = requester in REG ? REG[requester] : 0;
            const active = (requester in REG && requester !== "revokedHotel") || requester === "admin";
            const branch = role === ROLE.TOURIST && active ? requester === "touristOwner" : rho(role, rec.dataType, 0) && (role !== ROLE.HOTEL || requester === "hotelCreator") && consent;
            const expected = auth === "valid" && active && branch && rec.status === 0 && !rec.expired && shredded <= N - T;
            caseRows.push({ requester, dataType: rec.dataType, status: rec.status, expired: rec.expired, consent, sharesDestroyed: shredded, auth, granted, expected, agree: granted === expected });
          }
        provision(servers, T, rec.digest, rec.dek, { owner: W.touristOwner.address });
      }
  }
  writeCsv("e22_threshold_cases.csv", caseRows);
  const A = { cases: caseRows.length, agree: caseRows.filter((r) => r.agree).length, granted: caseRows.filter((r) => r.granted).length };
  log("E22 A", JSON.stringify(A));
  await (await crm.connect(W.touristOwner).setConsent(true)).wait();

  // ------------------------------------------------------------------ workload for B to E
  const live = [];
  for (let i = 0; i < 100; i++) live.push(await addRecord(1, 0, false, W.touristOwner.address));
  chainNow = (await provider.getBlock("latest")).timestamp;

  // ------------------------------------------------------------------ B. cross-server replay
  log("E22 B cross-server replay");
  let crossGranted = 0;
  let crossTried = 0;
  for (const rec of live.slice(0, 50)) {
    const req = await sign(W.health)("S1", rec.id); // addressed to S1
    await servers[0].releaseShare(req); // S1 serves it legitimately
    for (const other of [servers[1], servers[2]]) {
      crossTried++;
      await other.releaseShare({ ...req }).then(() => crossGranted++, () => {});
    }
  }
  const B = { attempts: crossTried, granted: crossGranted };
  log("E22 B", JSON.stringify(B));

  // ------------------------------------------------------------------ C. compromise of server state
  log("E22 C compromise");
  const C = { records: live.length, openedWithOneServer: null, openedWithTwoServers: null };
  // read objects through the storage service to avoid depending on file naming
  const openAll = async (stores) => {
    let ok = 0;
    for (const rec of live) {
      try {
        const ct = await storage.get(rec.digest, 0);
        const shares = stores.map((s) => ({ x: s.x, y: s.keystore.get(rec.digest).dek }));
        decryptPayload(ct, stores.length >= T ? combine(shares) : shares[0].y);
        ok++;
      } catch (e) {
        /* GCM authentication fails */
      }
    }
    return ok;
  };
  C.openedWithOneServer = Math.max(...(await Promise.all(servers.map((s) => openAll([s])))));
  C.openedWithTwoServers = await openAll([servers[0], servers[2]]);
  log("E22 C", JSON.stringify(C));

  // ------------------------------------------------------------------ D. latency
  log("E22 D latency");
  const latRows = [];
  const runSingle = async (rec) => {
    const ts = chainNow;
    const nonce = crypto.randomBytes(12).toString("hex");
    const signature = await W.health.signMessage(challengeMessage("release", String(rec.id), ts, nonce));
    return single.release({ target: String(rec.id), ts, nonce, signature, claimedAddress: W.health.address });
  };
  const runThr = (rec) => thresholdRelease({ servers, t: T, storage, recordId: rec.id, sign: sign(W.health) });
  const slow = (srv, delayMs) => {
    const orig = srv.releaseShare.bind(srv);
    srv.releaseShare = async (a) => {
      await new Promise((r) => setTimeout(r, delayMs));
      return orig(a);
    };
    return () => (srv.releaseShare = orig);
  };
  const measure = async (label, fn) => {
    const t = [];
    let ok = 0;
    for (let rep = 0; rep < 3; rep++)
      for (const rec of live) {
        const t0 = now();
        await fn(rec).then(() => ok++, () => {});
        t.push(ms(t0));
      }
    const s = stats(t);
    const row = { setting: label, requests: t.length, granted: ok, medianMs: s.p50, p95Ms: s.p95, meanMs: s.mean };
    latRows.push(row);
    log("E22 D", JSON.stringify(row));
  };
  for (let i = 0; i < 20; i++) await runSingle(live[i]); // warm-up
  await measure("single service", runSingle);
  await measure("2-of-3, all up", runThr);
  let undo = slow(servers[2], 100);
  await measure("2-of-3, one server +100 ms", runThr);
  undo();
  servers[1].available = false;
  await measure("2-of-3, one server down", runThr);
  servers[2].available = false;
  await measure("2-of-3, two servers down", runThr);
  servers[1].available = true;
  servers[2].available = true;
  writeCsv("e22_threshold_latency.csv", latRows);

  // ------------------------------------------------------------------ E. revocation
  log("E22 E revocation");
  const before = await runThr(live[0]).then(() => true, () => false);
  await (await reg.revokeParticipant(W.health.address)).wait();
  let deniedAfter = 0;
  for (const rec of live) deniedAfter += await runThr(rec).then(() => 0, () => 1);
  const E = { grantedBefore: before, deniedAfterRevocation: deniedAfter, of: live.length };
  log("E22 E", JSON.stringify(E));

  mergeSummary("E22", { n: N, t: T, differential: A, crossServerReplay: B, compromise: C, latency: latRows, revocation: E });
  await server.close();
  process.exit(A.agree === A.cases ? 0 : 1);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});

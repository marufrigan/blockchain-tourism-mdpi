/**
 * Backup rule: a key-store backup taken before a consent withdrawal re-exposes the shredded
 * records only until its backup key is destroyed at the end of the retention period.
 */
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { KeyStore } = require("../backend/src/services/keystore.service");
const { BackupVault } = require("../backend/src/services/backup.service");
const { encryptPayload, decryptPayload, sha256Hex } = require("../backend/src/utils/crypto");

describe("encrypted key-store backups (backup rule)", () => {
  const DAY = 86400;
  let now = 1772409600;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pctf-backup-"));
  const kek = crypto.randomBytes(32);
  const ks = new KeyStore({ dataDir: dir, kek });
  const vault = new BackupVault({ dataDir: dir, periodSec: DAY, retentionSec: 30 * DAY, nowFn: () => now });
  const tourist = "0x" + "ab".repeat(20);
  const recs = [1, 2, 3].map((k) => {
    const { ciphertext, dek } = encryptPayload({ stay: k });
    const digest = sha256Hex(ciphertext);
    ks.put(digest, dek, { owner: tourist });
    return { digest, ciphertext };
  });
  const readable = () => recs.filter((r) => ks.has(r.digest) && decryptPayload(r.ciphertext, ks.get(r.digest).dek).stay).length;
  let file;

  it("a backup is encrypted: it contains no wrapped key in clear", () => {
    file = vault.backup(ks);
    const raw = fs.readFileSync(file, "utf8");
    for (const r of recs) assert.ok(!raw.includes(r.digest.slice(2, 18)));
  });

  it("consent withdrawal shreds the live keys", () => {
    now += DAY;
    assert.strictEqual(ks.destroyAllOf(tourist), 3);
    assert.strictEqual(readable(), 0);
  });

  it("restoring the earlier backup within retention re-exposes the shredded records", () => {
    vault.restore(file, ks);
    assert.strictEqual(readable(), 3);
    ks.destroyAllOf(tourist); // shred again
  });

  it("after the retention period the backup key is destroyed and the backup cannot be restored", () => {
    now += 31 * DAY;
    assert.ok(vault.destroyExpired() >= 1);
    assert.throws(() => vault.restore(file, ks), /backup key destroyed/);
    assert.strictEqual(readable(), 0);
  });

  it("with the KEK and the backup file alone, the backup cannot be opened", () => {
    const b = JSON.parse(fs.readFileSync(file, "utf8"));
    const d = crypto.createDecipheriv("aes-256-gcm", kek, Buffer.from(b.iv, "hex"));
    d.setAAD(Buffer.from(`pctf-backup|${b.period}`));
    d.setAuthTag(Buffer.from(b.tag, "hex"));
    assert.throws(() => Buffer.concat([d.update(Buffer.from(b.body, "base64")), d.final()]));
  });
});

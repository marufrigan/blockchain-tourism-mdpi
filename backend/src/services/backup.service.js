/**
 * Encrypted key-store backups (backup rule of the erasure game, Definition 2).
 *
 * A backup of the key store is sealed with AES-256-GCM under a backup key K_bak that belongs
 * to one backup period. Backup keys are held only by this vault, never by the key-release
 * service, and are destroyed when the retention period that follows their backup period ends.
 * Restoring a backup taken before a withdrawal re-exposes shredded records only until then;
 * afterwards the backup cannot be opened, so erasure is complete.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ALGO = "aes-256-gcm";

class BackupVault {
  constructor({ dataDir, periodSec = 86400, retentionSec = 30 * 86400, nowFn }) {
    this.dir = path.join(dataDir, "backups");
    this.keyFile = path.join(dataDir, "backup-keys.json"); // kept apart from the key store
    this.periodSec = periodSec;
    this.retentionSec = retentionSec;
    this.nowFn = nowFn || (() => Math.floor(Date.now() / 1000));
    fs.mkdirSync(this.dir, { recursive: true });
    this.keys = fs.existsSync(this.keyFile) ? JSON.parse(fs.readFileSync(this.keyFile, "utf8")) : {};
  }

  _saveKeys() {
    fs.writeFileSync(this.keyFile, JSON.stringify(this.keys));
  }

  _period(t) {
    return Math.floor(t / this.periodSec);
  }

  /** Seal the current key-store contents; returns the backup file path. */
  backup(keystore) {
    const now = this.nowFn();
    const period = this._period(now);
    if (!this.keys[period]) {
      this.keys[period] = crypto.randomBytes(32).toString("hex");
      this._saveKeys();
    }
    const key = Buffer.from(this.keys[period], "hex");
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv(ALGO, key, iv);
    c.setAAD(Buffer.from(`pctf-backup|${period}`));
    const body = Buffer.concat([c.update(JSON.stringify(keystore.db)), c.final()]);
    const file = path.join(this.dir, `${period}-${now}-${crypto.randomBytes(4).toString("hex")}.bin`);
    fs.writeFileSync(file, JSON.stringify({ period, iv: iv.toString("hex"), tag: c.getAuthTag().toString("hex"), body: body.toString("base64") }));
    return file;
  }

  /** Destroy every backup key whose retention period has ended; returns how many. */
  destroyExpired() {
    const now = this.nowFn();
    let n = 0;
    for (const p of Object.keys(this.keys)) {
      const periodEnd = (Number(p) + 1) * this.periodSec;
      if (periodEnd + this.retentionSec <= now) {
        delete this.keys[p];
        n++;
      }
    }
    if (n) this._saveKeys();
    return n;
  }

  /** Restore a backup into a key store (for disaster recovery); fails once its key is gone. */
  restore(file, keystore) {
    const b = JSON.parse(fs.readFileSync(file, "utf8"));
    const hex = this.keys[b.period];
    if (!hex) throw new Error("backup key destroyed: backup cannot be restored");
    const d = crypto.createDecipheriv(ALGO, Buffer.from(hex, "hex"), Buffer.from(b.iv, "hex"));
    d.setAAD(Buffer.from(`pctf-backup|${b.period}`));
    d.setAuthTag(Buffer.from(b.tag, "hex"));
    keystore.db = JSON.parse(Buffer.concat([d.update(Buffer.from(b.body, "base64")), d.final()]).toString("utf8"));
    keystore._save();
  }
}

module.exports = { BackupVault };

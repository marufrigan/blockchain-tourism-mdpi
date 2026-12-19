const { ethers } = require("ethers");
const crypto = require("crypto");
const { deploy } = require("../../backend/src/lib/contracts");
const { startGanache } = require("../experiments/lib");
(async () => {
  const k = ethers.Wallet.createRandom().privateKey;
  const { server, provider } = await startGanache(18870, [k]);
  const w = new ethers.Wallet(k, provider);
  const G = (await deploy(w, "GovernanceTimelock", [[w.address], 1, 0, [w.address]])).contract;
  const iface = G.interface;
  // Mythril's two inputs: isRestrictive(bytes) with data = 0xe7909997 + 128 bytes (last byte 0 or 1)
  for (const last of ["00", "01"]) {
    const raw = "0xffb8f135" + "0".repeat(62) + "20" + "0".repeat(62) + "84" + "e7909997" + "0".repeat(248) + "0".repeat(6) + last + "0".repeat(56);
    const out = await provider.call({ to: G.address, data: raw }).then((r) => iface.decodeFunctionResult("isRestrictive", r)[0], (e) => "revert");
    console.log("mythril input, last byte", last, "->", out);
  }
  // random and malformed data: compare with a reference classification
  const setSel = iface.getSighash("isRestrictive") && ethers.utils.id("setPolicy(uint8,uint8,uint8,bool)").slice(0, 10);
  const revSel = ethers.utils.id("revokeParticipant(address)").slice(0, 10);
  let agree = 0, reverts = 0, n = 0;
  for (let t = 0; t < 2000; t++) {
    const kind = t % 4;
    let data;
    if (kind === 0) data = ethers.utils.hexlify(crypto.randomBytes(Math.floor(Math.random() * 200)));
    else if (kind === 1) data = setSel + ethers.utils.hexlify(crypto.randomBytes(Math.floor(Math.random() * 160))).slice(2);
    else if (kind === 2) data = setSel + ethers.utils.defaultAbiCoder.encode(["uint8", "uint8", "uint8", "bool"], [t % 5, (t >> 3) % 5, t % 2, t % 3 === 0]).slice(2);
    else data = revSel + ethers.utils.hexlify(crypto.randomBytes(32)).slice(2);
    n++;
    const got = await G.isRestrictive(data).then((r) => r, () => "revert");
    let want;
    const sel = data.slice(0, 10);
    if (data.length < 10) want = false;
    else if (sel === revSel) want = true;
    else if (sel === setSel) {
      const body = "0x" + data.slice(10);
      try {
        const words = (data.length - 10) / 2;
        if (words < 128) throw new Error("short");
        const v = ethers.BigNumber.from("0x" + data.slice(10 + 192, 10 + 256));
        want = v.gt(1) ? "revert" : v.isZero();
        for (let w2 = 0; w2 < 3; w2++) if (ethers.BigNumber.from("0x" + data.slice(10 + 64 * w2, 10 + 64 * (w2 + 1))).gt(255)) want = "revert";
      } catch (e) { want = "revert"; }
    } else want = false;
    if (got === "revert") reverts++;
    if (got === want) agree++;
  }
  console.log(JSON.stringify({ inputs: n, agreeWithReference: agree, reverted: reverts }));
  await server.close();
  process.exit(0);
})();

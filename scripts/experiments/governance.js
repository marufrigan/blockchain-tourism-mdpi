/**
 * E23 multi-signature, time-locked governance (GovernanceTimelock as the only administrator).
 * 2-of-3 signers, 48 h delay for changes that widen access, no delay for changes that remove it.
 * Checks who can change what, when a change takes effect, and what each step costs in gas.
 *
 *   node scripts/experiments/governance.js
 * Writes results/e23_governance_*.csv and merges key E23 into results/summary.json.
 */
const { ethers } = require("ethers");
const { deploySystem, deploy } = require("../../backend/src/lib/contracts");
const { writeCsv, mergeSummary, startGanache } = require("./lib");

const ROLE = { ADMIN: 0, TOURIST: 1, HOTEL: 2, HEALTH: 3, TOURISM: 4 };
const D = { INDIVIDUAL: 0, VENUE: 1, DIAGNOSTIC: 2, AGGREGATE: 3, CONFIG: 4 };
const DELAY = 48 * 3600;
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);

(async () => {
  const keys = Array.from({ length: 8 }, () => ethers.Wallet.createRandom().privateKey);
  const { server, provider } = await startGanache(18850, keys);
  const [boot, s1, s2, s3, outsider, ha, ha2, hotel] = keys.map((k) => new ethers.Wallet(k, provider));
  const sys = await deploySystem(boot);
  const reg = sys.registry.contract;
  const crm = sys.crm.contract;
  const gov = await deploy(boot, "GovernanceTimelock", [[s1.address, s2.address, s3.address], 2, DELAY, [reg.address, crm.address]]);
  const G = gov.contract;
  await (await reg.registerParticipant(G.address, ROLE.ADMIN, "governance")).wait();
  await (await reg.registerParticipant(ha.address, ROLE.HEALTH, "HA")).wait();
  await (await reg.registerParticipant(hotel.address, ROLE.HOTEL, "H")).wait();
  await (await reg.revokeParticipant(boot.address)).wait(); // the bootstrap admin steps down
  const gasRows = [{ step: "deploy GovernanceTimelock", gas: gov.gasUsed }];
  const checks = [];
  const check = (name, ok) => {
    checks.push({ check: name, passed: ok });
    log(ok ? "PASS" : "FAIL", name);
  };
  const reverts = async (p) => p.then((tx) => tx.wait()).then(() => false, () => true);
  const gasOf = async (p) => (await (await p).wait()).gasUsed.toNumber();
  const lastId = async () => (await G.proposalCount()).toNumber() - 1;
  const advance = async (sec) => {
    await provider.send("evm_increaseTime", [sec]);
    await provider.send("evm_mine", []);
  };

  // nobody acts alone
  check("bootstrap admin can no longer change policy", await reverts(crm.connect(boot).setPolicy(ROLE.ADMIN, D.INDIVIDUAL, 0, true, { gasLimit: 200000 })));
  check("a single signer cannot change policy directly", await reverts(crm.connect(s1).setPolicy(ROLE.ADMIN, D.INDIVIDUAL, 0, true, { gasLimit: 200000 })));
  check("a non-signer cannot propose", await reverts(G.connect(outsider).propose(crm.address, crm.interface.encodeFunctionData("setPolicy", [0, 0, 0, true]), { gasLimit: 300000 })));
  check("calls to other contracts are refused", await reverts(G.connect(s1).propose(outsider.address, "0x", { gasLimit: 300000 })));

  // widening: give administrators READ on individual data (the escalation of Proposition 1)
  const widen = crm.interface.encodeFunctionData("setPolicy", [ROLE.ADMIN, D.INDIVIDUAL, 0, true]);
  gasRows.push({ step: "propose (widening, includes first approval)", gas: await gasOf(G.connect(s1).propose(crm.address, widen)) });
  let id = await lastId();
  check("widening change cannot execute with one approval", await reverts(G.connect(s1).execute(id, { gasLimit: 300000 })));
  gasRows.push({ step: "approve", gas: await gasOf(G.connect(s2).approve(id)) });
  check("widening change cannot execute before the delay", await reverts(G.connect(s1).execute(id, { gasLimit: 300000 })));
  check("policy unchanged during the delay", !(await crm.isAllowed(ROLE.ADMIN, D.INDIVIDUAL, 0)));
  await advance(DELAY - 120);
  check("still locked 2 minutes before the delay ends", await reverts(G.connect(s1).execute(id, { gasLimit: 300000 })));
  await advance(120);
  gasRows.push({ step: "execute setPolicy (widening)", gas: await gasOf(G.connect(s1).execute(id)) });
  check("widening change applied after approvals and delay", await crm.isAllowed(ROLE.ADMIN, D.INDIVIDUAL, 0));

  // veto: a pending grant can be stopped by any one signer
  const reg2 = reg.interface.encodeFunctionData("registerParticipant", [ha2.address, ROLE.HEALTH, "HA2"]);
  await (await G.connect(s1).propose(reg.address, reg2)).wait();
  id = await lastId();
  await (await G.connect(s2).approve(id)).wait();
  gasRows.push({ step: "cancel (veto by a third signer)", gas: await gasOf(G.connect(s3).cancel(id)) });
  await advance(DELAY);
  check("vetoed change cannot execute", await reverts(G.connect(s1).execute(id, { gasLimit: 300000 })));
  const [, ha2Role] = await reg.roleOf(ha2.address);
  check("vetoed registration not applied", !(await reg.isActive(ha2.address)) && Number(ha2Role) === 0);

  // onboarding through governance, as a cost comparison with direct administration
  await (await G.connect(s1).propose(reg.address, reg2)).wait();
  id = await lastId();
  await (await G.connect(s2).approve(id)).wait();
  await advance(DELAY);
  gasRows.push({ step: "execute registerParticipant (widening)", gas: await gasOf(G.connect(s1).execute(id)) });
  check("health authority registered through governance", await reg.isActive(ha2.address));

  // restriction: revocation and withdrawal of a right take effect once approved
  const revoke = reg.interface.encodeFunctionData("revokeParticipant", [hotel.address]);
  gasRows.push({ step: "propose (restrictive, includes first approval)", gas: await gasOf(G.connect(s1).propose(reg.address, revoke)) });
  id = await lastId();
  await (await G.connect(s2).approve(id)).wait();
  gasRows.push({ step: "execute revokeParticipant (no delay)", gas: await gasOf(G.connect(s1).execute(id)) });
  check("revocation applied without delay", !(await reg.isActive(hotel.address)));
  const narrow = crm.interface.encodeFunctionData("setPolicy", [ROLE.ADMIN, D.INDIVIDUAL, 0, false]);
  await (await G.connect(s1).propose(crm.address, narrow)).wait();
  id = await lastId();
  await (await G.connect(s3).approve(id)).wait();
  gasRows.push({ step: "execute setPolicy (withdrawing, no delay)", gas: await gasOf(G.connect(s1).execute(id)) });
  check("right withdrawn without delay", !(await crm.isAllowed(ROLE.ADMIN, D.INDIVIDUAL, 0)));
  const flags = (await G.queryFilter(G.filters.Proposed(), 0, "latest")).map((e) => ({ data: e.args.data, restrictive: e.args.restrictive }));
  check("restrictive classification of setPolicy(..., false)", flags.some((f) => f.data === narrow && f.restrictive));
  check("widening classification of setPolicy(..., true)", flags.some((f) => f.data === widen && !f.restrictive));
  check("revocation classified as restrictive", flags.some((f) => f.data === revoke && f.restrictive));

  // every step is visible on-chain
  const ev = await G.queryFilter(G.filters.Proposed(), 0, "latest");
  check("every proposal emitted a Proposed event naming its proposer", ev.length === (await G.proposalCount()).toNumber() && ev.every((e) => [s1.address].includes(e.args.proposer)));

  writeCsv("e23_governance_checks.csv", checks);
  writeCsv("e23_governance_gas.csv", gasRows);
  const summary = { signers: 3, threshold: 2, delaySec: DELAY, checks: checks.length, passed: checks.filter((c) => c.passed).length, gas: gasRows };
  mergeSummary("E23", summary);
  log("E23", JSON.stringify(summary));
  await server.close();
  process.exit(summary.passed === summary.checks ? 0 : 1);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});

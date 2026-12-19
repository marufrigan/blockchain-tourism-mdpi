/**
 * E21 privacy-utility trade-off of coarse published times.
 *
 * Section 6.8 shows that rounding the published check-in and check-out times reduces
 * metadata linkage. This script measures what the same rounding costs in exposure matching.
 * Times are published conservatively at granularity g: check-in is rounded down and check-out
 * is rounded up to a multiple of g, so every published stay contains the true stay. The signed
 * overlap min(b, d) - max(a, c) can only grow when both intervals grow, so a match on true times
 * is still a match on published times (recall stays 1) and the cost appears as extra notices
 * (precision below 1). The ground truth is the matching rule of Eq. (7) on the exact times.
 *
 * Same workload generator, diagnosis draw (seed 4242), window (w = 10 days) and look-back
 * (s_max = 3 days) as E16 in scripts/experiments/extended.js. Matching is computed on plaintext
 * identities: E5 and E16 show that the on-chain matcher returns exactly the plaintext result,
 * so the on-chain run is not repeated here.
 *
 *   node scripts/analysis/coarsening.js
 * Writes results/e21_coarsening.csv and merges key E21 into results/summary.json.
 */
const { rng, writeCsv, mergeSummary, buildWorkload } = require("../experiments/lib");
const { signedOverlap } = require("../../backend/src/services/exposure.service");

const DAY = 86400;
const epochOf = (t) => Math.floor(t / DAY);
const T0 = 1772409600;
const tD = T0 + 14 * DAY;
const tFrom = tD - 10 * DAY;

function diagnoses(W) {
  const R = rng(4242);
  const staysBy = new Map();
  for (const st of W.stays) (staysBy.get(st.tourist) || staysBy.set(st.tourist, []).get(st.tourist)).push(st);
  const cand = W.tourists.filter((t) => staysBy.get(t).some((s) => s.tEnd >= tFrom));
  const diag = [];
  while (diag.length < 15) {
    const t = cand[Math.floor(R() * cand.length)];
    if (!diag.includes(t)) diag.push(t);
  }
  return { diag, staysBy };
}

/** Exposed pseudonyms (tourist, check-in day) for one diagnosis, on the given time fields. */
function exposedSet(W, staysBy, patient, theta, startOf, endOf) {
  const out = new Set();
  const byVenue = W.byVenue;
  for (const s of staysBy.get(patient)) {
    if (signedOverlap(startOf(s), endOf(s), tFrom, tD) < 0) continue;
    const vs = Math.max(startOf(s), tFrom);
    const ve = Math.min(endOf(s), tD);
    for (const o of byVenue.get(s.venue)) {
      if (o.tourist === patient) continue;
      if (signedOverlap(startOf(o), endOf(o), vs, ve) >= theta) out.add(`${o.tourist}:${epochOf(o.tStart)}`);
    }
  }
  return out;
}

const configs = [
  { tourists: 950, venues: 30 },
  { tourists: 3800, venues: 30 },
  { tourists: 1900, venues: 10 },
];
const grans = [1, 900, 3600, 6 * 3600, DAY];
const thetas = [0, 3600];

const rows = [];
for (const c of configs) {
  const W = buildWorkload({ tourists: c.tourists, venues: c.venues });
  W.byVenue = new Map();
  for (const st of W.stays) (W.byVenue.get(st.venue) || W.byVenue.set(st.venue, []).get(st.venue)).push(st);
  const { diag, staysBy } = diagnoses(W);
  for (const theta of thetas) {
    const truth = diag.map((p) => exposedSet(W, staysBy, p, theta, (s) => s.tStart, (s) => s.tEnd));
    for (const g of grans) {
      const down = (t) => Math.floor(t / g) * g;
      const up = (t) => Math.ceil(t / g) * g;
      let tp = 0;
      let fp = 0;
      let fn = 0;
      let gt = 0;
      const touristsNotified = new Set();
      const touristsExposed = new Set();
      diag.forEach((p, k) => {
        const m = exposedSet(W, staysBy, p, theta, (s) => down(s.tStart), (s) => up(s.tEnd));
        for (const x of m) {
          truth[k].has(x) ? tp++ : fp++;
          touristsNotified.add(x.split(":")[0]);
        }
        for (const x of truth[k]) {
          if (!m.has(x)) fn++;
          touristsExposed.add(x.split(":")[0]);
        }
        gt += truth[k].size;
      });
      const row = {
        tourists: c.tourists, venues: c.venues, records: W.stays.length, thetaSec: theta, granularitySec: g,
        groundTruth: gt, notified: tp + fp, truePositives: tp, falsePositives: fp, falseNegatives: fn,
        precision: +(tp / Math.max(1, tp + fp)).toFixed(4), recall: +(tp / Math.max(1, tp + fn)).toFixed(4),
        falseNoticesPerDiagnosis: +(fp / diag.length).toFixed(2),
        touristsExposed: touristsExposed.size, touristsNotified: touristsNotified.size,
      };
      rows.push(row);
      console.log(JSON.stringify(row));
    }
  }
}
writeCsv("e21_coarsening.csv", rows);
mergeSummary("E21", rows);

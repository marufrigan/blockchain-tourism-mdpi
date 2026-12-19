#!/usr/bin/env bash
# Proves all lemmas of the PCTF Tamarin models and writes the summaries to results/.
# Tested with tamarin-prover 1.10.0 and Maude 3.5.
set -euo pipefail
cd "$(dirname "$0")"
out=../../results/e24_tamarin_summary.txt
: > "$out"
for f in pctf_key_release_tls.spthy pctf_key_release_tls_unbound.spthy pctf_key_release.spthy pctf_key_release_threshold.spthy pctf_key_release_no_fs.spthy; do
  echo "### $f" | tee -a "$out"
  tamarin-prover --prove "$f" +RTS -N1 -RTS 2>&1 | sed -n '/summary of summaries/,$p' | grep -E "verified|falsified|incomplete|WARNING|processing time" | tee -a "$out"
done

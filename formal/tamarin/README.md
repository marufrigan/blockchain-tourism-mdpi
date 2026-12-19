# Tamarin models of the PCTF key-release protocol

| File | Model | Result |
|---|---|---|
| `pctf_key_release.spthy` | single key-release service; signed request bound to the requester's ephemeral Diffie-Hellman share (channel binding); chain state, nonce set, key store, shredding | all 6 lemmas verified |
| `pctf_key_release_threshold.spthy` | 2-of-3 threshold release; symbolic Shamir shares; server-named requests; full compromise of any server | all 5 lemmas verified |
| `pctf_key_release_no_fs.spthy` | as the first model, but the channel key is sent encrypted to the service's long-term key (no forward secrecy) | secrecy and erasure falsified, as expected |

Lemmas: request authentication (Theorem 4), no replay, release only while the on-chain grant
holds, payload secrecy (Theorem 1), secrecy after shredding (Proposition 2) and, for the
threshold model, secrecy against one fully compromised server.

Run with `./run_tamarin.sh` (tamarin-prover 1.10.0, Maude 3.5; a few seconds per model).
Results: `results/e24_tamarin_summary.txt`.

The prototype's signed challenge does not yet carry a channel binding such as a TLS exporter
value; a model of the unbound handshake did not terminate, so that configuration is not covered.

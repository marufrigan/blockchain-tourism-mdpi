# Tamarin models of the PCTF key-release protocol

| File | Model | Result |
|---|---|---|
| `pctf_key_release_tls.spthy` | the prototype's message format: signed challenge `<release, S, i, nonce, exporter>` over TLS, modelled as a secure channel whose session value stands for the TLS exporter; the adversary may steal the service's TLS key and impersonate it | 6/6 lemmas verified |
| `pctf_key_release_tls_unbound.spthy` | the same without the exporter in the signature | secrecy and erasure falsified (relay of a captured request) |
| `pctf_key_release.spthy` | single service with an explicit ephemeral Diffie-Hellman channel whose requester share is signed | 6/6 lemmas verified |
| `pctf_key_release_threshold.spthy` | 2-of-3 threshold release with symbolic Shamir shares; full compromise of any one server | 5/5 lemmas verified |
| `pctf_key_release_no_fs.spthy` | channel key sent under the service's long-term key (no forward secrecy) | secrecy and erasure falsified |

Lemmas: request authentication (Theorem 4), no replay, release only while the on-chain grant
holds, payload secrecy (Theorem 1), secrecy after shredding (Proposition 2) and, for the
threshold model, secrecy against one fully compromised server. All results are symbolic:
cryptography is assumed perfect.

Run with `./run_tamarin.sh` (tamarin-prover 1.10.0, Maude 3.5; a few seconds per model).
Results: `results/e24_tamarin_summary.txt`.

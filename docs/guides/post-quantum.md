# Post-quantum cryptography

AETHERION protects its traffic and signatures against "harvest now, decrypt later" attacks and
future quantum computers, and keeps working with clients and tools that are not yet
post-quantum (CAP-SEC-031). Everything here is **hybrid**: a post-quantum algorithm runs next to a
classical one, so security holds if either does.

## TLS key exchange (ML-KEM)

When aetherd serves TLS itself (`AETHER_TLS_CERT_FILE` / `AETHER_TLS_KEY_FILE`), it offers the
hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 (FIPS 203 ML-KEM combined
with ECDH), from Go's standard library. `AETHER_TLS_PQC` chooses the policy:

| Value | Behaviour |
|---|---|
| `preferred` (default) | Hybrid groups first; classical X25519/P-256/P-384 still accepted for older clients. |
| `required` | Hybrid groups only and TLS 1.3 only. Clients without ML-KEM support cannot connect. |
| `off` | Classical groups only. For interoperability testing, not production. |

The worker reads the same variable for its connection to the control plane, so a worker with
`AETHER_TLS_PQC=required` refuses a control plane that cannot negotiate a hybrid group.
Current browsers (Chrome, Edge, Firefox, Safari) and Go 1.24+ clients negotiate X25519MLKEM768.

`GET /api/v1/crypto` (no sign-in needed; it names algorithms, never keys) reports the policy and
what *your* connection negotiated:

```json
{"tls": {"terminated_by_aetherd": true, "post_quantum_mode": "required", "groups": ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]},
 "connection": {"tls": true, "version": "TLS 1.3", "group": "X25519MLKEM768", "post_quantum": true, "cipher_suite": "TLS_AES_128_GCM_SHA256"},
 "signatures": {"attestations": ["ed25519", "ml-dsa-65"], "blueprints": ["ed25519"]}}
```

If a load balancer or ingress terminates TLS in front of aetherd, the response says the request
arrived without TLS: configure post-quantum key exchange on that proxy (for example nginx or
HAProxy built with OpenSSL 3.5+, or a cloud load balancer that offers ML-KEM).

## Signatures (ML-DSA)

Each organization now has an ML-DSA-65 (FIPS 204) signing key next to its Ed25519 key, created on
first use and sealed with the platform master key like the Ed25519 one. Both appear under
`GET /orgs/{org}/signing-keys` with their `algorithm`.

- **Attestations** (`POST /artifacts/{id}/attestations`) are DSSE envelopes with two signatures,
  Ed25519 and ML-DSA-65. Any DSSE verifier that trusts either key accepts them. The attestation
  reports `post_quantum: true` when the ML-DSA signature verifies with an active key, and
  `algorithms` lists what verified.
- **Offline:** `aeth artifact verify-envelope envelope.json PUBKEY` accepts either key; give the
  ML-DSA public key to check the post-quantum signature alone.
- **Policy:** set `require_post_quantum: true` in the supply-chain policy and SLSA provenance
  counts only when its ML-DSA signature verifies. Revoking the ML-DSA key makes the same
  attestations classical-only, so they then fail that policy.

## Not yet post-quantum

- Blueprint signatures, artifact signatures in cosign's simple-signing format, licence files and
  extension signing still use Ed25519 only.
- Outbound provider connections use Go's defaults: hybrid groups are offered and used when the
  target supports them, but not required.
- ML-DSA comes from Cloudflare's CIRCL library until Go ships `crypto/mldsa`; it is not a
  FIPS 140-3 validated module.

Tested by `pkg/pqc/pqc_test.go` (real TLS handshakes in each mode, ML-DSA sign and verify,
tampering), `pkg/attest/attest_test.go#TestSignAllPostQuantum`,
`internal/api/pqc_e2e_test.go#TestPostQuantumTLS` (the API over TLS in required mode) and
`internal/api/supplychain_e2e_test.go#TestSupplyChain` (dual-signed attestations, offline ML-DSA
verification, the policy and key revocation).

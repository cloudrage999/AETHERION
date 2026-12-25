# Worker identity (mTLS)

Workers authenticate to the control plane with short-lived client certificates instead of a
shared secret (CAP-SEC-019). Each cell runs its own workload CA; a certificate names exactly
one worker, as the URI `spiffe://aetherion/<cell>/worker/<worker-id>`, and is only good for
client authentication.

## How it works

1. A platform administrator issues an **enrollment token** for one worker id. Tokens are single
   use, last 1 minute to 24 hours (default 60 minutes), and are stored only as a SHA-256 hash.
2. The worker generates its own ECDSA P-256 key in its identity directory (`key.pem`, mode
   0600). The key never leaves the worker. It sends a CSR with the token to
   `POST /worker/v1/enroll` and receives a certificate valid for `AETHER_WORKER_CERT_TTL`
   (default 24h, 10m to 168h).
3. When two thirds of the lifetime has passed, the worker renews over mutual TLS at
   `POST /worker/v1/renew`. The certificate it replaces stays valid, so requests in flight
   still succeed, but only the *current* certificate can renew, and a certificate two
   renewals old is refused.
4. Revoking a worker stops all of its certificates on the next request and burns any unused
   enrollment tokens for it. A revoked id cannot be enrolled again; enroll a new id instead.

Every step (enrollment created, enrolled, renewed, revoked) is written to `worker_events`.
The workload CA key is sealed with the platform master key and bound to the cell id.

## Configuration

Control plane (`aetherd`):

| Variable | Meaning |
|---|---|
| `AETHER_TLS_CERT_FILE`, `AETHER_TLS_KEY_FILE` | Serve HTTPS directly. Needed for mTLS, because the TLS handshake carries the client certificate. Client certificates are requested, never required, so browsers are unaffected. |
| `AETHER_TLS_PQC` | Post-quantum key exchange: `preferred` (default), `required` or `off`. Read by aetherd and the worker; see [post-quantum cryptography](post-quantum.md). |
| `AETHER_WORKER_AUTH` | `token` (default, shared `AETHER_WORKER_TOKEN`), `mtls+token` (certificates preferred, the token still works during migration), or `mtls` (certificates only; the shared token is refused and need not be set). |
| `AETHER_WORKER_CERT_TTL` | Certificate lifetime, default `24h`. |

Worker (`aeth-worker`):

| Variable | Meaning |
|---|---|
| `AETHER_WORKER_IDENTITY_DIR` | Where the key and certificate live. Setting it turns identity on and requires a stable `AETHER_WORKER_ID`, the id the certificate names. |
| `AETHER_WORKER_ENROLL_TOKEN` | Used only when there is no usable certificate. Remove it after the first start. |
| `AETHER_CONTROL_PLANE_CA_FILE` | CA bundle for the control plane's server certificate, if it is not publicly trusted. |

If a TLS-terminating proxy sits in front of `aetherd`, it ends the handshake and the client
certificate never reaches the control plane: route `/worker/v1/` with TLS passthrough, or keep
`AETHER_WORKER_AUTH=token` behind that proxy.

## Rolling out

```sh
# 1. serve TLS and accept both
AETHER_TLS_CERT_FILE=/etc/aether/tls.crt AETHER_TLS_KEY_FILE=/etc/aether/tls.key AETHER_WORKER_AUTH=mtls+token aetherd

# 2. per worker: issue a token (platform administrator session)
curl -X POST https://cp.example/api/v1/platform/workers/enrollments \
  -H "Authorization: Bearer $AES" -d '{"worker_id":"edge-1","ttl_minutes":30}'

# 3. start the worker with an identity directory and the token
AETHER_WORKER_ID=edge-1 AETHER_WORKER_IDENTITY_DIR=/var/lib/aether-worker \
  AETHER_WORKER_ENROLL_TOKEN=aew_... aeth-worker

# 4. once every worker shows up in GET /api/v1/platform/workers, switch to AETHER_WORKER_AUTH=mtls
```

`GET /api/v1/platform/workers` lists workers with their current serial, expiry, last contact
and revocation, plus the active mode and the CA certificate.

## Tested

`internal/api/workload_e2e_test.go#TestWorkerIdentity` runs the control plane behind TLS and
checks: only platform administrators manage workers; expired, reused and wrong-id tokens are
refused; the certificate carries the worker identity and client-auth usage only; in `mtls`
mode the shared token is refused while the certificate claims and completes a real discovery
job; a certificate cannot act for another worker id; renewal and the two-renewal cutoff; that a
superseded certificate cannot renew; revocation; the event trail; and the shared token in
`mtls+token` mode.

Not covered yet: the `aetherd` binary's own HTTPS listener is exercised only by build and
manual runs, not by an automated test.

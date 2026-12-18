# Installation subscription (licenses, non-billing)

AETHERION is Apache-2.0 software. A subscription (CAP-ADM-005) records a support agreement for an
installation: who it is for, the edition and support level, its dates, and the subscribed
amounts of organizations, users, connections and workers. **It never switches anything off.**
An expired or exceeded subscription produces warnings for platform administrators and nothing
else. No payment data is handled.

## Issuing (issuer side, offline)

```sh
aeth offline keygen --out issuer                      # issuer.key stays offline; issuer.pub is shipped
aeth license sign --key issuer.key --id lic-2027-001 --customer "Example Corp" --edition enterprise \
  --support 24x7 --expires 2027-12-31 --orgs 3 --users 50 --workers 20 --out example.lic
aeth license verify example.lic --trust issuer.pub
```

The document is JSON: the license, the signing key id and an Ed25519 signature over the
license's compact JSON form, so re-indenting the file keeps it valid and editing any value
breaks it.

## Installing

Point aetherd at the trusted issuer keys (several keys in one PEM file allow rotation):

```sh
AETHER_LICENSE_PUBKEYS=/etc/aetherion/license-keys.pem
```

Then, as a platform administrator:

```sh
aeth license install example.lic
aeth license show
aeth license remove
```

or `PUT`, `GET` and `DELETE /api/v1/platform/license`. Installing refuses documents signed by an
untrusted key, changed after signing, or already expired. The status is one of `community`
(none installed), `valid`, `expiring` (under 30 days), `expired` or `not_yet_valid`, with live
usage and a warning per exceeded limit. The installed document is verified again on every
read, so removing its key from `AETHER_LICENSE_PUBKEYS` makes it show as no longer verifying.
Every installation and removal stays in the history with who did it.

Organization members, including organization administrators, cannot read or change the
subscription.

Evidence: `internal/license/license_test.go#TestSignVerifyEvaluate` and
`internal/api/license_e2e_test.go#TestLicense`.

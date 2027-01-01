# Stand-ins, emergency access, maintenance windows and audit streams

What keeps a team working when an approver is away, something is on fire, or changes may only run at
night, without giving up the rule that nobody approves their own work.

## Stand-ins

Whoever may approve can name somebody who does it while they are away: **Governance, Stand-ins**, or

```sh
aeth standin add USER_ID --until 2027-02-01T08:00:00Z --reason "on holiday"
```

- It covers approving changes, migration steps and cutovers, and remote access, or the part of these
  that is named. It lasts at most 30 days and can start later.
- The stand-in decides with the role that the absent person has **at that moment**. If that person
  loses the role or leaves the organization, the stand-in loses it too.
- A stand-in cannot approve their own request, nor a request of the person they stand in for. The two
  of them count as one approval where policy asks for two.
- It cannot be passed on, and only a signed-in person can set it up, for themselves only.
- Projects with limited access stay limited: the stand-in needs access to the project themselves.
- The approval and the audit log (`approval.stand_in`) say in whose place it was given.

Everything else keeps using the person's own role. Purchases, data queries, work items and AI approvals cannot
be passed on.

## Emergency access

A higher role (`operator`, `approver` or `admin`) for 15 minutes to 8 hours, with a reason.

- **People on the list** take it at once. An administrator puts them there, with the highest role and
  time; nobody can add themselves. Each use has to be reviewed by somebody else when it is over.
- **Everybody else** sends a request, and a person who manages members grants or denies it. A request
  nobody decides within 4 hours lapses.

```sh
aeth emergency take --reason "checkout is down, restarting it" --minutes 30
aeth emergency approve ID ; aeth emergency review ID justified "the restart was needed"
```

Administrators are notified when it is asked for and when it starts. **Needs attention** lists open
requests and uses that wait for a review. The review shows every audit entry of that person in that
time and keeps them as an evidence bundle.

It never includes managing members, tokens or AI agents, changing policy, freezes, windows or compliance
settings, organization administration, or approving purchases. It does not help anybody approve their
own change. It works in a signed-in session only: API tokens and service accounts gain nothing from
it. It ends by itself, and the person or an administrator can end it earlier. Work that was started
with it, such as a change that is running, goes on.

This is about people inside an organization. Getting back into an installation whose administrators
are all locked out is a different task and is still done on the server.

## Maintenance windows

Under **Governance**, an administrator declares when changes to an environment may start:

```sh
aeth windows weekly "Sunday night" --env production --days sun --at 23:00 --minutes 180 --tz Europe/Berlin
aeth windows once "Extra for the release" --env production --at 2027-02-03T20:00:00Z --minutes 60
```

An environment with at least one **weekly** window is changed only inside its windows. A window for
**one** occasion adds to them. An environment without a weekly window is changed at any time.

An approved change outside the window stays `approved` and shows when it is going to start
(`scheduled_for`). When the window opens, policy is evaluated again. If it is stricter than at the
approval, or a freeze began, the change goes back for an approval. The worker also compares the plan
with the target as it is then, so a change whose target moved is planned again. A plan older than 72
hours is always planned again.

An admin or owner who did not ask for the change can start it at once, with a reason
(**Start now**, `aeth changes start-now ID --comment REASON`). That is recorded in the change's history and the audit log.

Steps of a [failover](failover.md) do not wait, because an outage is going on. Migration cutovers outside a
window need an admin or owner who gives a reason, as they do during a freeze. A window limits when a change **starts**. It
does not stop a change that is still running when it closes. Times follow the clock of the time zone;
a start that the change to summer time skips moves one hour later.

## Trying a policy on past changes

See [change policies](change-policies.md#on-past-changes).

## Sending the audit log to another system

An owner or administrator names up to five HTTPS addresses under **Compliance**, or with
`aeth audit streams add siem https://collector.example/in --sign local:stream-key --auth local:stream-auth`.

Every audit entry is posted there within seconds, as `application/x-ndjson`, in the lines of an
[audit export](compliance.md): with its sequence number and hashes. The receiver can check the chain itself
and sees a gap or a later change.

- **In order, at least once.** The position moves only after the destination answered with a 2xx
  status. An entry may come twice after a lost answer; use `seq` to drop the second one.
- **Retries** wait 5 seconds and up to about 45 minutes. The console shows how many entries are
  waiting and the last error. Redirects are not followed.
- **Signature.** `X-Aetherion-Signature: sha256=…` is the HMAC-SHA256 of `X-Aetherion-Timestamp`, a dot and the
  body. `authorization_ref` is sent as the `Authorization` header. Both are secret references and are never
  shown again.
- Private addresses need `AETHER_AUDIT_STREAM_ALLOW_PRIVATE=true` on the server. Link-local addresses are always refused.
- If [retention](compliance.md) removes entries before a destination took them, the stream goes on after the
  gap and says so.

The formats of particular products, such as syslog or CEF, are not built in; most collectors accept
JSON lines over HTTPS.

Tests: `internal/api/authority_e2e_test.go`, `internal/change/windows_test.go`.

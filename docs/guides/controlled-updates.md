# Controlled updates of AETHERION itself

AETHERION checks, has approved and records an update of itself (CAP-ADM-007). A person installs it, in
the way the installation was made: Compose, Helm or the Linux services. AETHERION has no rights over
the machine it runs on, so somebody who breaks into it cannot use it to replace its programs.

Only platform administrators see and do this: in the console under **Settings**, **Platform**, or with
`aeth updates`. Acting needs a signed-in person, not an API token.

## Steps

```sh
aeth updates request v1.4.0 --package sha256:... --note "security fixes"
scripts/backup.sh "$DATABASE_URL" /var/lib/aetherion/blobs /backups/before-1.4.0
aeth updates backup ID /backups/before-1.4.0/manifest.json
aeth updates approve ID        # another administrator
aeth updates start ID          # then install the new version
aeth updates show ID           # what the new version found
```

1. **Ask.** Give the exact version the new programs report. That is how AETHERION recognizes them;
   `v1.4.0` and `1.4.0` are the same. One update can be open at a time.
2. **Approve.** Somebody other than who asked. When the installation has no second platform
   administrator, the requester may, and the record says so. An approval is good for 7 days and only
   for the version that was running.
3. **Start.** These must hold, or the person who starts says why not, and that is kept:

   | Check | Needed |
   |---|---|
   | Version | not older than the running one |
   | Backup | a manifest under 24 hours old, with the same database migrations as now |
   | Running work | no change is being carried out |
   | Change freezes | none that covers production, in any organization |

4. **Install.** New changes wait, for 30 minutes at most, and start by themselves afterwards. Policy
   and plan are checked again then. Failovers do not wait.
5. **Self-check.** The new version looks at the database changes it made, compares how many
   organizations, people, changes and pieces of evidence there are with the count at the start, verifies
   every audit log, and waits until a worker has finished a job (10 minutes at most). The update ends as
   *verified* or *failed*, with each finding.

An update that no new version confirms within two hours counts as failed.

## Going back

An older version refuses to start on a newer database. Going back means restoring the backup together
with the old programs (`scripts/restore.sh`). What was done after the backup is lost, this record too.

## Limits

- The backup check reads the manifest only. AETHERION cannot open the file: try a restore yourself.
- Nothing stops a person from installing without this. The running version and its database changes
  then have no record here.
- With several control planes, the old and new versions run side by side for a moment. The check runs
  on the one that leads the schedulers.

## Tested

- `internal/api/updates_e2e_test.go`: who may act, every check, held changes, the confirmation, lost
  records and a version that never comes. The new version is the same code under another name there.
- `scripts/controlled-update-test.sh`: real programs, a real backup, the command line, and a new control
  plane that confirms itself. Both builds come from one source tree.
- `scripts/upgrade-test.sh`: an older version and its database changes, without this record.
- `web/e2e/updates.spec.ts`: the console.

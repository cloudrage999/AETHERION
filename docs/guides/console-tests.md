# Console browser tests

`web/e2e` holds Playwright tests that drive the real console in Chromium against a real
control plane and worker. `scripts/ui-e2e-server.sh` (Playwright's web server) creates a
throwaway database, starts `aetherd` with the demo seed and the built console, and one
worker that discovers the simulated demo platform. Nothing is mocked.

```sh
cd web
npm run build
npm run e2e        # needs a local PostgreSQL; AETHER_UI_ADMIN_URL overrides the default
```

| Test | Checks |
|---|---|
| `workspace.spec.ts` | Command Center counters from live discovery and their links; every workspace view loads without page errors, console errors or error boxes; inventory and topology graph show discovered infrastructure; the resource onboarding wizard |
| `a11y.spec.ts` | axe-core WCAG 2.2 A/AA rules on 15 views and the login page |

Every test fails on an uncaught page error or a console error. CI runs them in the
`console-e2e` job and keeps traces of failures.

The accessibility test is automated only. It does not replace a manual audit with a screen
reader and keyboard-only navigation, which has not been done.

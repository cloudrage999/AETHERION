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
| `rtl.spec.ts` | Persian: `dir=rtl` and `lang=fa`, translated navigation and Command Center, sidebar on the right, no horizontal overflow, Persian digits, Vazirmatn, graphs kept left-to-right, WCAG checks in Persian, persistence across sign-in and back to English |
| `a11y.spec.ts` | axe-core WCAG 2.2 A/AA rules on 15 views and the login page |

Every test fails on an uncaught page error or a console error. CI runs them in the
`console-e2e` job and keeps traces of failures.

The accessibility test is automated only. It does not replace a manual audit with a screen
reader and keyboard-only navigation, which has not been done.

## Localization

Strings are keyed by their English text in `web/src/lib/i18n.tsx`, so anything untranslated
falls back to English. Layout uses logical utilities (`ps-`, `me-`, `start-`, `text-end`, ...)
so right-to-left mirrors without per-page rules. Persian currently covers navigation, the
header, the login page and the Command Center.

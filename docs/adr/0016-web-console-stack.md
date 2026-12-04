# ADR-0016: Web console stack

- Status: Accepted
- Date: 2026-12-04

## Decision
React 19 + TypeScript, Vite, TanStack Query for server state, React Router for routing,
Tailwind CSS v4 for styling with a token-based dark-first design system, Radix primitives for
accessible components, `@xyflow/react` for the resource graph, `lucide-react` icons. The console
talks only to the public REST API, is served as static files by `aetherd`, and never receives
secret values.

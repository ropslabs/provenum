# ADR 0003: Frontend with React

- Status: accepted
- Date: 2026-12-01

## Context

Provenum needs a modern web UI built on progressive disclosure (summary → action queue →
affected assets → evidence), embedded into the single Go binary via `go:embed`.
The project has one maintainer; most code is written with an AI coding agent (Claude Code).

Options considered: React, Svelte 5 / SvelteKit, templ + HTMX, Vue 3.

- **Svelte** produces less and more readable code, but Svelte 5 (runes) changed the syntax
  significantly and AI agents still mix old and new syntax more often.
- **templ + HTMX** keeps everything in Go and fits progressive disclosure well, but highly
  interactive parts (filters, charts, live operation timelines) take more effort.
- **React** has the largest ecosystem (tables, charts, virtualisation, component libraries),
  the lowest error rate for AI-written code, and the largest pool of potential contributors.

## Decision

Use **React + TypeScript + Vite** as a single-page app in `web/`, built to `web/dist` and
embedded with `go:embed`.

- Styling: Tailwind CSS; components based on shadcn/ui (copied into the repo, not a runtime dependency).
- Server state: TanStack Query. Routing: TanStack Router or React Router (pick one in M5, keep it simple).
- Live updates: native `EventSource` on `/api/v1/events`.
- No SSR, no Next.js, no React Server Components — the Go server serves the API and static files.
- Keep dependencies minimal; every new frontend dependency is justified in the commit message.

## Consequences

- The build needs Node.js for the frontend; Go-only contributors can still build the backend
  without it (the server must start without an embedded UI and say so clearly).
- `package-lock.json` is committed; CI runs `npm ci` and `npm audit --omit=dev`.
- Revisit only if the UI becomes a maintenance burden; a switch requires a new ADR.

## Amendment 2026-12-14: routing without a library

The router came in M4, before the Assets view. The UI has a handful of pages with plain addresses
(`/`, `/where?q=…`, `/actions/{id}`, the Assets view's pages), so `web/src/router.tsx` (about 100
lines on the History API) does the routing instead of TanStack Router or React Router: no new
dependency, as this ADR asks. Links are plain `<a href>` elements that navigate within the page on a
plain left click, so they open in a new tab and can be shared; the server answers every path that is
not a file with `index.html`. The build files moved from `/assets/` to `/static/`, so `/assets/…`
can be the Assets view's pages. Shared links of the earlier query navigation (`/?where=…`,
`/?action=…`) are redirected. The way back is the address the page was opened from, kept in
the history entry; before a link uses it, `safePath` (`web/src/safePath.ts`) accepts only a path on
this site (one leading `/`, not `//`, no scheme, no backslash, no control characters, still this
origin once resolved), anything else is the overview. The web UI's tests run with Node's own
`node:test` after `tsc` (`npm test`, part of `make test`), no test framework. Revisit when the pages need nested layouts, loaders or typed search
parameters beyond what this covers: then TanStack Router, as above.

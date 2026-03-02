# security-check

Advanced web security scanning platform (phased build).

## Current scaffold

- `apps/web`: Next.js web UI (scan form + status view)
- `apps/api`: Fastify API (scan lifecycle endpoints)
- `apps/worker`: Worker skeleton (pipeline executor)
- `packages/shared`: Shared contracts and enums
- `packages/scoring`: CVSS and normalized risk helper
- `packages/reporting`: HTML/JSON report generator

## Quick start

Prerequisites:

- PostgreSQL running and reachable via `DATABASE_URL`
- Redis running and reachable via `REDIS_URL`
- Playwright Chromium binaries for JS-rendered crawling:
   - `npx playwright install chromium`

1. Install dependencies:
   - `npm install`
2. Generate Prisma client:
   - `npm run prisma:generate`
3. Apply DB migration:
   - `npm run prisma:migrate`
4. Run API:
   - `npm run dev:api`
5. Run worker:
   - `npm run dev:worker`
6. Run web:
   - `npm run dev:web`

## Notes

- This is the initial implementation baseline from Plan v2.
- Deep integrations (`Nuclei`, `ZAP`, `sqlmap`, `ffuf`) are scaffolded as adapter slots and will be integrated incrementally.

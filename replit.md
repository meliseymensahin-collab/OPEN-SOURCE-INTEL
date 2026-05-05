# Workspace

## Overview

pnpm workspace monorepo using TypeScript. Each package manages its own dependencies.

## Stack

- **Monorepo tool**: pnpm workspaces
- **Node.js version**: 24
- **Package manager**: pnpm
- **TypeScript version**: 5.9
- **API framework**: Express 5
- **Database**: PostgreSQL + Drizzle ORM
- **Validation**: Zod (`zod/v4`), `drizzle-zod`
- **API codegen**: Orval (from OpenAPI spec)
- **Build**: esbuild (CJS bundle)

## Key Commands

- `pnpm run typecheck` — full typecheck across all packages
- `pnpm run build` — typecheck + build all packages
- `pnpm --filter @workspace/api-spec run codegen` — regenerate API hooks and Zod schemas from OpenAPI spec
- `pnpm --filter @workspace/db run push` — push DB schema changes (dev only)
- `pnpm --filter @workspace/api-server run dev` — run API server locally

See the `pnpm-workspace` skill for workspace structure, TypeScript setup, and package details.

## Artifacts

### osint-tool (React + Vite, path: `/`)
Dusty pink OSINT Domain Analyzer frontend. Pages:
- `home.tsx` — scan form, recent operations, system status
- `report.tsx` — live scan result page (tabbed: Overview, Infrastructure, DNS, Security, Exposure)
- `report-by-id.tsx` — historical scan page (same tabs, same new features)
- `alerts.tsx` — alert notification list
- `compare.tsx` — side-by-side domain comparison
- `schedules.tsx` — scheduled scan management

### api-server (Express 5, port 8080, path: `/api`)
OSINT backend. Key files:
- `src/lib/osint.ts` — all analysis logic (DNS, subdomains, ports, tech stack, headers, cloud, HIBP)
- `src/routes/osint.ts` — REST handlers
- `src/lib/scheduler.ts` — 5-minute interval scheduled scans
- `src/lib/emailNotification.ts` — Resend email alerts

### lib/api-spec (OpenAPI + Orval codegen)
Contract-first spec at `lib/api-spec/openapi.yaml`. Codegen populates:
- `lib/api-client-react/src/generated/` — React Query hooks + Zod schemas

### lib/db (Drizzle ORM)
Schema at `lib/db/src/schema.ts`. `analysis` table stores full `DomainReport` JSON.

## Features Implemented

1. **Subdomain discovery** — crt.sh, HackerTarget, OTX, Anubis, RapidDNS, URLScan, brute-force, HTTP crawl
2. **DNS records** — A, AAAA, MX, TXT, NS, CNAME, SOA
3. **Open ports** — Shodan API, fallback to common port defaults
4. **Technology detection** — HTML/header fingerprinting (CMS, CDN, framework, server, analytics)
5. **Security checks** — SPF, DMARC, DNSSEC, SSL, HTTPS redirect, CAA, zone transfer
6. **Risk scoring** — 0-100 composite (network, DNS, email, SSL breakdown)
7. **CVE lookups** — Shodan CVE data per service version
8. **Scheduled scans** — 5-minute interval, change detection, alerts
9. **Email notifications** — Resend API on scan complete
10. **PDF export** — react-pdf full report download
11. **Compare** — side-by-side domain comparison
12. **Website screenshot** — thum.io (free, no key), shown in Overview tab
13. **Score Breakdown table** — per-check points table, shown in Overview tab
14. **HTTP Security Headers** — HEAD request checks 6 OWASP headers, shown in Security tab
15. **Cloud Infrastructure detection** — CNAME/NS/MX/A pattern matching (20+ providers), shown in Infrastructure tab
16. **HIBP email breach check** — requires `HIBP_API_KEY` env var; gracefully shows N/A without key

## Environment Secrets

- `RESEND_API_KEY` — email notifications (configured)
- `SESSION_SECRET` — session signing (configured)
- `SHODAN_API_KEY` — port/CVE data (configured)
- `HIBP_API_KEY` — email breach lookup (NOT configured — HIBP check shows N/A)
- `NOTIFICATION_EMAIL` — `meliseymensahin@gmail.com` (set in api-server env)

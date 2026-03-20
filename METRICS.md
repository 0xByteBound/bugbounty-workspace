# Metrics

> Auto-updated after each report resolution. Source of truth for program selection decisions.

---

## Overall

| Metric | Value |
|--------|-------|
| Total reports submitted | 0 |
| Accepted (paid) | 0 |
| Duplicate | 0 |
| Informative | 0 |
| Pending triage | 0 |
| **Acceptance rate** | 0% |
| **Total earned** | €0 / $0 |
| **Avg bounty (accepted)** | — |
| **Duplicate rate** | 0% |

---

## By program

| Program | Platform | Reports | Accepted | Duplicate | Info | Earned | Density score |
|---------|----------|---------|----------|-----------|------|--------|---------------|
| SimScale | Intigriti | 3 | — | 0 | 0 | — | Low (Go) |
| Notion | HackerOne | 1 | 0 | 1 | 0 | $0 | High (No-Go) |
| HubSpot | HackerOne | 0 | — | — | — | — | Medium |
| Shopify | HackerOne | 0 | — | — | — | — | High (Signal req.) |

---

## By pyramid level

| Level | Reports | Accepted | Dup | Acceptance rate |
|-------|---------|----------|-----|-----------------|
| L1 | 0 | 0 | 0 | — |
| L2 | 0 | 0 | 0 | — |
| L3 | 0 | 0 | 0 | — |
| L4 | 3 | — | 0 | pending |
| L5 | 0 | 0 | 0 | — |
| L6 | 0 | 0 | 0 | — |

---

## By vulnerability class

| Class | Reports | Accepted | Dup | Notes |
|-------|---------|----------|-----|-------|
| BOLA/IDOR | 4 | — | 1 | Notion dup (known since 2022) |
| CSRF | 1 | — | 0 | SimScale |
| Auth Bypass | 1 | — | 0 | SimScale |
| Chain (multi) | 3 | — | 0 | SimScale chain |
| Token leak | 0 | — | — | HubSpot pending |

---

## Report log

| Date | Program | Report ID | Title | Level | Status | Bounty |
|------|---------|-----------|-------|-------|--------|--------|
| 2026-03-13 | SimScale | SIMSCALE-O95E6S5H | IDOR — Cross-Account | L4 | Triage | — |
| 2026-03-15 | SimScale | SIMSCALE-384HWLOS | CSRF via Cookie Fallback + WADL | L4 | Triage | — |
| 2026-03-15 | SimScale | SIMSCALE-GZ6DNQY8 | Auth Bypass via Insecure Cookie | L4 | Triage | — |
| 2026-03-20 | Notion | H1-3612573 | BOLA syncRecordValuesMain | L2 | Duplicate | $0 |

---

## Lessons learned log

| Date | Source | Lesson |
|------|--------|--------|
| 2026-03-20 | Notion duplicate | syncRecordValues known since Jul 2022 — pre-submission search would have caught this |
| 2026-03-20 | Notion duplicate | High bounty total ($8M) ≠ accessible surface. Density metric flags this as No-Go |
| 2026-03-15 | SimScale success | Domain specificity (CAD/CFD) is the most reliable duplicate filter |

---

*Update this file after every report status change.*

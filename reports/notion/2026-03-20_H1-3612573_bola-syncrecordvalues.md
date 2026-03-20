# Report — Notion Labs / H1-3612573

> **Status:** ~~Submitted~~ ~~Triage~~ `[x] Duplicate`
>
> **Last updated:** 2026-03-20

---

## Metadata

| Field | Value |
|-------|-------|
| **Program** | Notion Labs (HackerOne) |
| **Platform** | HackerOne |
| **Report ID** | #3612573 |
| **Asset** | Product API |
| **Submitted at** | 2026-03-20 |
| **Submitted by** | @0xbytebound |
| **Bounty tier** | — (Duplicate) |
| **Bounty paid** | $0 |
| **CVSS vector** | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| **CVSS score** | 6.5 HIGH |
| **Pyramid level** | L2 (BOLA — known pattern, not domain-specific) |
| **Duplicate of** | #1652283 (Informative — July 28, 2022) |

---

## Vulnerability title

```
BOLA — Unauthorized cross-user data access via syncRecordValuesMain,
getRecentPageVisits, and getPageVisits
```

---

## Summary

Three endpoints in Notion's internal API v3 (`syncRecordValuesMain`, `getRecentPageVisits`, `getPageVisits`) lacked server-side authorization checks, allowing an authenticated user to read profile data, navigation history, and page visitor lists belonging to arbitrary other users.

---

## Attack chain

1. **FIND-001** — `syncRecordValuesMain` — read `user_root`, `notion_user`, `user_settings` of victim by supplying victim's `user_id`
2. **FIND-002** — `getRecentPageVisits` — retrieve victim's full page visit history including private page titles
3. **FIND-003** — `getPageVisits` — enumerate all users who visited a specific private page

**Prerequisite:** Free Notion account — no prior relationship with victim required (unconfirmed — see outcome analysis)

---

## Triage timeline

| Date | Event |
|------|-------|
| 2026-03-20 | Submitted |
| 2026-03-20 | Closed as Duplicate of #1652283 by @h1_analyst_diva |

---

## Program response

```
Thank you for your submission. After reviewing your report, this issue has been
previously reported and assessed in report #1652283. Both reports describe
unauthenticated access to user PII (email, name, profile photo) by supplying
arbitrary notion_user UUIDs to the syncRecordValues API endpoint, including
access to the same internal service accounts.

The original report was evaluated by the program's engineering team and closed
as Informative, indicating this is known product behavior that has not been
prioritized for rearchitecture. This vulnerability has been reported multiple
times since the original submission in July 2022.
```

---

## Counter-arguments sent

Requested secondary review on `getRecentPageVisits` and `getPageVisits` — argued these endpoints expose navigation history and document access patterns (behavioral data), not PII — a distinct class of data from the original #1652283 which only covered profile PII.

---

## Outcome analysis

**What went well:**
- Chain was well-documented with three correlated endpoints
- CVSS vector was accurately calculated
- Counter-argument was well-framed (non-adversarial, specific)

**What could be improved:**
- Pre-submission search on hacktivity would have found the pattern immediately
- Notion's density metric (73 hackers, $8M+ paid) should have flagged this as No-Go for L1-L2 surfaces before any testing began

**Duplicate risk in hindsight:** 100% predictable. `syncRecordValues` is the most-reported Notion API endpoint. High-density program + generic API endpoint = guaranteed duplicate.

**Pyramid level assigned pre-submission:** L3 (incorrect — cross-user API access without domain knowledge)
**Pyramid level in hindsight:** L2 (known pattern, no domain specificity required)

---

## Lessons learned

- High program bounty total ($8M) signals saturation, not opportunity. Apply density metric before testing.
- `syncRecordValues` is the equivalent of `/api/v1/user?id=X` for Notion — the most-tested endpoint in the program.
- `getRecentPageVisits` and `getPageVisits` were genuinely novel — if submitted as standalone reports focused on behavioral data (not PII), outcome might differ. Counter-argument pending.

---

## Evidence index

> Evidence files stored locally only.

| File | Description | Location |
|------|-------------|----------|
| `burp_syncrecord.png` | Request/response showing cross-user data | `evidence/notion/H1-3612573/` |
| `burp_pagivisits.png` | getRecentPageVisits with victim's page titles | `evidence/notion/H1-3612573/` |
| `triage_response.png` | HackerOne triage message | `evidence/notion/H1-3612573/` |

# bugbounty-workspace

Private workspace — bug bounty research, tooling, protocols and report history.

## Structure

```
bugbounty-workspace/
│
├── framework/                  ← AI Pentest Framework (bugbounty-ai)
│   ├── agents/
│   ├── encoders/
│   ├── graphs/
│   ├── utils/
│   └── scripts/
│
├── docs/                       ← Protocols, mental maps, session notes
│   ├── protocols/              ← anti_duplicate_protocol.md, burp_scope.md
│   ├── mental-maps/            ← per-target mental maps (notion, simscale...)
│   └── session-notes/          ← raw notes per research session
│
├── reports/                    ← One directory per target program
│   ├── _template/              ← Blank report template — copy for each new finding
│   │   └── REPORT_TEMPLATE.md
│   ├── notion/
│   ├── simscale/
│   ├── hubspot/
│   └── shopify/
│
├── templates/                  ← Reusable assets
│   ├── report_template.md      ← HackerOne / Intigriti report template
│   ├── target_profile.md       ← Target qualification template
│   └── session_checklist.md    ← Pre-session checklist
│
├── scripts/                    ← Auxiliary scripts (not part of framework)
│
├── assets/                     ← Shared recon wordlists, payloads, configs
│   ├── payloads/
│   ├── wordlists/
│   └── burp/
│
├── .gitignore                  ← Secrets, HAR files, .env — never committed
└── METRICS.md                  ← Running metrics: programs, findings, outcomes
```

## Report naming convention

```
reports/{target}/{YYYY-MM-DD}_{PROGRAM-ID}_{short-title}.md

Examples:
  reports/simscale/2026-03-15_SIMSCALE-O95E6S5H_idor-cross-account.md
  reports/notion/2026-03-20_H1-3612573_bola-syncrecordvalues.md
  reports/hubspot/2026-03-16_TBD_token-leak-reset-password.md
```

## Commit convention

```
feat(target): add new finding
docs(protocol): update anti-duplicate rules
report(simscale): SIMSCALE-O95E6S5H — triage accepted HIGH
fix(framework): fix parse_har binary blob handling
chore: update .gitignore
```

## Security rules

- NEVER commit `.env`, `token_v2`, `X-API-KEY`, session cookies or real credentials
- HAR files with real session data → local only, listed in `.gitignore`
- Anonymize all victim IDs before committing report templates
- Evidence screenshots → local `/evidence/` folder, never pushed

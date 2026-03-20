# Session checklist — {TARGET} / {DATE}

---

## Pre-session (before opening Burp)

- [ ] Target profile reviewed (`templates/target_profile.md`)
- [ ] Anti-Duplicate Protocol consulted (`docs/protocols/`)
- [ ] Hacktivity / leaderboard searched for similar findings
- [ ] Pyramid level of planned tests confirmed (L3 or below)
- [ ] `.env` and secrets confirmed NOT in repo (`git status`)
- [ ] Test accounts ready (`@intigriti.me` or `@wearehackerone.com`)
- [ ] Burp scope configured (correct domains, exclude CDN/static)
- [ ] Proxy history cleared for clean session HAR
- [ ] Rate limit noted and respected (SimScale: 2 req/sec)

---

## During session

- [ ] Burp intercepting all in-scope requests
- [ ] Capturing IDs in notes (space_id, project_id, block_id, user_id)
- [ ] Screenshots at every finding step
- [ ] Raw Burp request/response saved for each finding
- [ ] Not testing OOS endpoints
- [ ] Staying within rate limit

---

## Post-session

- [ ] HAR exported and saved locally (`evidence/{target}/session-{date}.har`)
- [ ] AI Pentest Framework run on HAR (`python scripts/run_ai.py --target {target}`)
- [ ] Findings with score ≥ 6.0 reviewed manually in Burp Repeater
- [ ] IDs anonymized in any notes before saving to repo
- [ ] Session notes saved (`docs/session-notes/{date}-{target}.md`)
- [ ] METRICS.md updated if any report status changed

---

## Pre-submission (before each report)

- [ ] Exact finding title searched in program hacktivity — no match found
- [ ] CVSS vector manually calculated and documented
- [ ] Steps to reproduce tested from clean account — reproducible in <15 min
- [ ] Pyramid level confirmed: L3 or below, OR part of L4+ chain
- [ ] Evidence index documented in report template
- [ ] Report filed in `reports/{target}/YYYY-MM-DD_{ID}_{title}.md`

---

## Notes

```
{free-form session notes}
```

# Zooplus Bug Bounty — Findings Analysis
**Date:** 2026-03-10
**Target:** zooplus.com (HackerOne Program)
**Researcher:** r00tbeer

---

## Status do Recon

| Fase | Status | Output |
|---|---|---|
| httpx — endpoints live | ✅ Done | recon/httpx/endpoints_2026-03-09.json (26 endpoints) |
| GAU/Wayback | ✅ Done | recon/wayback/gau_2026-03-10.txt |
| JS download (281 files) | ✅ Done | recon/js/files/*.js |
| JS deobfuscation | ✅ Done | recon/js/deobfuscated/*.js |
| Nuclei scan | ⏳ Pendente | — |
| CVE lookup | ⏳ Pendente | — |
| Authenticated recon (Caido) | ⏳ Pendente | — |

---

## Framework AI — Estado Atual

- **Total nodes:** 13.455
- **Modelos:** rdpahalavan/bert (classificação) + cisco-ai/SecureBERT2-NER + SecureBERT2-vuln
- **JS files ingeridos:** 281 (fix aplicado: js/*.js → js/files/*.js)
- **Falsos positivos conhecidos:** URLs de produto (/shop/...), RegExp.exec(), innerHTML em libs

---

## Findings

---

### [F-001] Open Redirect — FormSubmissionRedirectionHelper
**Arquivo:** `recon/js/files/098fc121.js`
**Severidade:** Medium (estimada)
**Status:** 🔍 Em validação

**Código:**
```javascript
static redirectHandler(data, url) {
    if (data.new_tab) {
      window.open(url, js_vars.cta_redirection_target)
    } else {
      window.location.href = url  // sink — url vem de API response
    }
}
```

**Hipótese:** Se o endpoint que retorna `data` aceitar `url` controlável
pelo usuário, é open redirect explorável para phishing.

**Próximo passo:**
- [ ] Rastrear quem chama `redirectHandler` nos outros JS files
- [ ] Identificar qual endpoint retorna o `data` com o campo `url`
- [ ] Testar se o endpoint aceita `url` externo (https://evil.com)

---

### [F-002] XSS via history.state — popstate handler
**Arquivo:** `recon/js/files/e8361ddf.js`
**Severidade:** Medium (estimada)
**Status:** 🔍 Em validação

**Código:**
```javascript
window.addEventListener('popstate', (e) => {
    if (e.state && e.state.newHtml) {
        this.pageBlockTarget.innerHTML = e.state.newHtml  // sink
    }
})
```

**Hipótese:** `newHtml` vem de resposta do servidor via fetch —
se o servidor retornar HTML não sanitizado baseado em input do
usuário, é XSS stored/reflected.

**Fluxo completo:**
```
user input (form) → fetch(jobSearchUrlWithParams)
  → response.text() → replaceSearchPage()
    → recordLocalHistoryState() → history.pushState({newHtml})
      → popstate event → innerHTML = newHtml  ← XSS?
```

**Próximo passo:**
- [ ] Testar endpoint de jobs search com payload XSS nos params
- [ ] Verificar se Turbo.renderStreamMessage sanitiza o HTML
- [ ] Confirmar se pageBlockTarget está em página pública ou autenticada

---

### [F-003] API Endpoint Exposto — log_requests
**Arquivo:** `recon/js/files/d91f4e31.js`
**Severidade:** Informational / Low
**Status:** 🔍 Em validação

**Código:**
```javascript
fetch(`/api/v1/public/log_requests/${action}`, {
    referrer: window.location.href,
    cache: 'no-store'
})
```

**Hipótese:** Parâmetro `action` controlável — testar path traversal,
log injection, e enumeração de outros endpoints /api/v1/.

**Próximo passo:**
- [ ] curl GET /api/v1/public/log_requests/test
- [ ] Testar path traversal: /../users, /../admin
- [ ] Enumerar /api/v1/ com wordlist

---

### [F-004] API Key Exposta em Bundle JS (DESCARTADO)
**Arquivo:** `recon/js/files/3b2bbf51.js`
**Severidade:** Informational
**Status:** ✅ Descartado — chave client-side inválida

**Motivo:** GET com e sem a chave retornam 403 idêntico.
Key é client-side only, sem acesso real ao backend.

---

### [F-005] Subdomínios Históricos (DESCARTADO)
**Exemplos:** controller-legacy.*, cgicsr21raw-*, cloudfronteuropewester.*
**Severidade:** N/A
**Status:** ✅ Descartado — todos NXDOMAIN (URLs da Wayback Machine)

---

## Infraestrutura Mapeada

| Asset | Detalhes |
|---|---|
| CDN | CloudFront (3.173.182.x) |
| WAF | shop-wall-prod-zooplus-com.shopwallp.ext.aws.zooplus.io |
| Backend | istio-envoy (Kubernetes) |
| Stack | Next.js, React, Webpack, Rails (Turbo/Stimulus) |
| brandbook.zooplus.com | Webflow + Cloudflare |
| careers.zooplus.com | Rails + Hotwire/Stimulus + Elementor |

## Subdomínios Internos (inacessíveis externamente)
```
explore-bff-api-dev.shopk8sd.int.aws.zooplus.io
feedback-review-api-dev.shopk8sd.int.aws.zooplus.io
food-advisor-backend-dev.ndbk8sd.int.aws.zooplus.io
geo-ip-lookup-api-dev.shopk8sd.int.aws.zooplus.io
shop-central-media-server-dev.shpmediad.int.aws.zooplus.io
content-bff-dev.cmsd.ext.aws.zooplus.io
content-bff.cmsp.ext.aws.zooplus.io
```
Todos retornam 403 CloudFront — VPC interna, sem acesso externo.

---

## Pendências Críticas

- [ ] **Caido proxy** — navegar fluxos autenticados para mapear APIs reais
- [ ] **Nuclei scan** — rodar em endpoints live
- [ ] **Validar F-001** — rastrear chamadas de redirectHandler
- [ ] **Validar F-002** — testar XSS no jobs search da careers.zooplus.com
- [ ] **Validar F-003** — testar log_requests endpoint
- [ ] **Enumerar /api/v1/** — wordlist em endpoints descobertos


---
## Update 2026-03-10 — F-001 Status

**F-001 — Open Redirect:** Fluxo confirmado no código JS:
```
form submit → Turbo Stream response
→ sendToApplyUrl(JSON.parse(this.dataset.redirect))
→ ApplyUrl.redirectOrPostToApplyUrl(data)
→ window.location.href = data.apply.url  ← sink
```
O endpoint real do form de apply é carregado dinamicamente via Turbo
Stream após clique em "Apply Now" — não acessível via curl estático.

**Bloqueio:** Requer Caido/browser com sessão para interceptar o
request real e testar se `data.apply.url` aceita domínio externo.

**Próximo passo:** Configurar Caido → navegar até vaga → clicar
"Apply Now" → interceptar o Turbo Stream response → verificar se
`dataset.redirect` ou `data.apply.url` é controlável.


---
## Update 2026-03-10 — F-002 Descartado

**F-002 — XSS via popstate:** DESCARTADO

Testes confirmaram que o parâmetro `q` é devidamente encoded pelo servidor:
- `<script>` → não refletido
- `javascript:alert(1)` → `javascript%3Aalert%281%29`
- Reflexão ocorre apenas em atributos `href` de paginação — contexto seguro

O sink `innerHTML = e.state.newHtml` não é atingível via input externo
sem sessão autenticada e controle do servidor.


---
## Update 2026-03-10 — F-007 Descartado

**F-007 — /me/ endpoints sem autenticação:** DESCARTADO

Todos os endpoints /me/ têm comportamento intencional:
- /me/settings    → cookie preferences pública
- /me/metadata    → retorna struct vazia sem sessão
- /me/consents    → configuração pública de cookie consent
- /me/locations   → tracking anônimo de geolocalização
- js_vars.bot=true confirmado — servidor detecta curl como bot


---
## Update 2026-03-10 — Status Final

| Finding | Descrição | Status | Severidade |
|---|---|---|---|
| F-001 | Open Redirect — FormSubmissionRedirectionHelper | ❌ Descartado | — |
| F-002 | XSS via popstate — jobs search | ❌ Descartado | — |
| F-003 | API endpoint /api/v1/public/log_requests/ | ⏳ Não testado | Low |
| F-006 | Google Maps API Key exposta e sem restrições | ✅ Reportar | Medium |
| F-007 | /me/ endpoints sem autenticação | ❌ Descartado | — |

### F-001 — Motivo do descarte
data-url no Turbo Stream response é inteiramente server-side controlado.
Servidor define o redirect baseado no job_id + call_to_action_id.
Usuário não influencia o valor de data-url via input do form.
Confirmado via Caido — response:
  <turbo-stream data-url="https://jobs.smartrecruiters.com/..." action="redirectTo">

### F-002 — Motivo do descarte
Parâmetro q devidamente URL-encoded pelo servidor.
Sink innerHTML = e.state.newHtml não atingível via input externo.
javascript:alert(1) → javascript%3Aalert%281%29


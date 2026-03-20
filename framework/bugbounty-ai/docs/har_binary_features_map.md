# HAR Binary Blob Support — Feature Spec & Findings Analysis

> **Contexto**: análise do `app.hubspot-burp.har` (30 requests, 4 findings reportados).  
> Este documento cobre (1) o que os logs actuais revelam e os CVSS corretos, (2) os gaps de vocabulário dos encoders, e (3) o plano de implementação das novas features.

---

## 1. Análise dos Findings Actuais

### Finding 1 — `auth_bypass` score 8.5 → **FALSO POSITIVO DE CATEGORIA**

| Campo | Valor |
|---|---|
| Endpoint | `GET /hublytics/session-replay/v1/config` |
| Categoria atribuída | `auth_bypass` |
| Score atribuído | 8.5 (CRITICAL) |
| **Categoria correta** | `privacy_misconfiguration` / `session_replay_pii` |
| **CVSS v3.1 correto** | `AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N` → **5.8 MEDIUM** |

**O que o log revela:**

O endpoint retorna a configuração do gravador rrweb para o fluxo de signup:

```json
{
  "sr_privacy_config": {
    "maskSelector": [],
    "blockSelector": [],
    "unmaskSelector": [],
    "defaultMaskLevel": "conservative"
  },
  "sr_sampling_config": {
    "capture_enabled": true,
    "sample_rate": 1.0
  }
}
```

- `capture_enabled: true` + `sample_rate: 1.0` = **100% das sessões de signup gravadas**
- `maskSelector: []` com `defaultMaskLevel: "conservative"` — o nível "conservative" do rrweb mascara `<input type="password">` por padrão, **mas não mascara** `<input type="email">` nem campos de texto do formulário de registro
- O endpoint é **intencionalmente público** (frontend JS precisa ler essa config) — não é um auth bypass
- O `_classify_har_entry` disparou `auth_bypass` porque o path contém `/session-replay/` e a URL tem `api_key=` sem `Authorization` header — o regex `/admin|/internal|/config` acertou `/v1/config`

**Por que o score 8.5 está errado:**

O endpoint não retorna dados do usuário, só config de gravação. O risco real é que a HubSpot está capturando sessões de signup com campos de email em texto plano, enviando para `send.hsbrowserreports.com` (header `reporting-endpoints`). Isso é um achado de **privacidade/GDPR**, não auth bypass.

**CVSS correto — justificativa vetorial:**

| Métrica | Valor | Motivo |
|---|---|---|
| AV | Network | Acessível remotamente |
| AC | Low | Sem condição especial |
| PR | None | Sem autenticação |
| UI | None | Sem interação do usuário |
| S | Changed | rrweb envia dados para domínio terceiro (`hsbrowserreports.com`) |
| C | Low | Config apenas, não dados de usuário diretamente |
| I | None | Sem escrita |
| A | None | Sem negação de serviço |

---

### Finding 2 — `info_disclosure` score 7.0 → **SCORE INFLADO**

| Campo | Valor |
|---|---|
| Endpoint | `GET /conversations-visitor/53/threads/utk/{UTK}` |
| Categoria atribuída | `info_disclosure` |
| Score atribuído | 7.0 (HIGH) |
| **Categoria correta** | `tracking_id_enumeration` (needs verification) |
| **CVSS v3.1 correto** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` → **5.3 MEDIUM** |

**O que o log revela:**

- URL contém `UTK` (User Tracking Key) como segmento de path: `/threads/utk/dccd48b9c97f4e65a3471a2a38386957`
- Resposta é um **bundle HTML de 67 KB** — shell da SPA `conversations-visitor-ui`, sem PII visível no snippet
- O `_INFO_DISCLOSURE_RE` disparou por encontrar termos de disclosure no corpo do HTML (provavelmente `debug`, `internal` em comentários JS do bundle)
- Score 7.0 foi atingido por `pii_exposure` (body com `email` do cookie `hs_login_email=0xbytebound@wearehackerone.com`) — mas esse email vem do **request**, não da resposta

**Risco real:** Se o UTK (32 hex chars) é predizível ou sequencial, permite enumerar conversas de chat de visitantes. Precisa de teste manual: trocar UTK por UTK+1.

---

### Finding 3 — `info_disclosure` score 7.0 → **CATEGORIA ERRADA, RISCO SUBESTIMADO**

| Campo | Valor |
|---|---|
| Endpoint | `POST /api/login-api/v1/google/init` |
| Categoria atribuída | `info_disclosure` |
| Score atribuído | 7.0 (HIGH) |
| **Categoria correta** | `oauth_implicit_flow` + `csrf_insufficient_state` |
| **CVSS v3.1 correto** | `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N` → **6.8 MEDIUM** (podendo ser HIGH se open redirect confirmado) |

**O que o log revela:**

```json
{
  "nonce": "CN7I6LjPMxIZAJ-ANN4OB2r7mSYVtJ2yydFZEdQoeDPEZhoDbmEx",
  "redirectUrl": "https://accounts.google.com/o/oauth2/auth?
    client_id=466680526474.apps.googleusercontent.com
    &response_type=id_token
    &redirect_uri=https://app.hubspot.com/login/googleLoginRedirect
    &state={\"client\":\"HUBSPOT\",\"rememberLogin\":true}"
}
```

Três problemas reais no OAuth flow:

1. **`response_type=id_token`** — OAuth 2.0 Implicit Flow, **depreciado desde RFC 9700 / OAuth 2.1**. O `id_token` é retornado no fragment da URL, ficando exposto em logs de servidor, Referer headers e history do browser
2. **`state` sem binding de CSRF** — `state` contém apenas `{"client":"HUBSPOT","rememberLogin":true}`. Não há nonce, não há origin, não há session binding. Um atacante pode iniciar o flow e substituir o state
3. **CSRF header ausente** — o POST para `/google/init` não inclui `X-Hubspot-Csrf-Hubspotapi` (presente em outros endpoints), inconsistente com o padrão de proteção da própria HubSpot

O encoder classificou como `info_disclosure` porque o nonce aparece na resposta — correto sintaticamente, mas a categoria certa é `oauth_misconfiguration`.

---

### Finding 4 — `idor_candidate` score 6.0 → **PROVÁVEL FALSO POSITIVO**

| Campo | Valor |
|---|---|
| Endpoint | `GET /api/livechat-public/v1/bots/public/bot/10122865/welcomeMessages` |
| Categoria atribuída | `idor_candidate` |
| Score atribuído | 6.0 (MEDIUM) |
| **Categoria correta** | Precisa de verificação — provavelmente false positive |
| **CVSS v3.1 se confirmado** | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` → **5.3 MEDIUM** |
| **CVSS se false positive** | **0.0** |

**O que o log revela:**

- Path contém `/bots/public/` — o segmento `public` indica API intencionalmente pública
- Bot ID `10122865` = prefixo `B-10122865` no campo `actorId` da resposta — bot ID é referência opaca, não ID de usuário
- Sem `Authorization` header — consistente com API pública de chatbot
- Resposta contém apenas mensagens de boas-vindas configuradas pelo admin do portal

**Por que o `_IDOR_RE` disparou:** O regex atual não tem lookahead negativo para `/public/`. A sequência `/v1/bots/public/bot/10122865` casa com o padrão `/{v1}/{path}/{NUMERIC_ID}`.

**Para confirmar ou descartar:** `GET /api/livechat-public/v1/bots/public/bot/10122864/welcomeMessages` — se retornar dados de outro portal, é IDOR. Se 404 ou dados do mesmo portal, false positive.

---

## 2. Gaps de Vocabulário dos Encoders

O projeto usa modelos `text-to-classification` já treinados (SecureBERT, CodeBERT). Esses modelos têm vocabulário fixo treinado em CVEs, advisory texts e code snippets de segurança genéricos. Eles **não conhecem**:

### 2.1 Gaps no SecureBERT (text-classification)

| Termo/padrão | Por que o modelo erra | Impacto |
|---|---|---|
| `session_replay`, `rrweb`, `capture_enabled` | Domínio de analytics/privacidade, não aparece em CVEs | Classifica como `auth_bypass` por associação com `/config` |
| `response_type=id_token` | Padrão OAuth 2.0 implicit — exige conhecimento de RFCs | Classifica como `info_disclosure` genérico |
| `state={"client":"HUBSPOT"}` | CSRF no OAuth é domínio especializado | Não detecta — passa em branco |
| `maskSelector: []` | Específico de rrweb/Hotjar API | Não detecta risco de privacidade |
| `utk` (user tracking key) | Sigla HubSpot-específica | Classifica como URL genérica |
| `firealarm/v4/alarm` | Nome de endpoint interno da HubSpot | Sem categoria |
| `hublytics` | Analytics proprietário da HubSpot | Sem categoria |

### 2.2 Gaps no `_classify_har_entry` (regras em `parsers.py`)

| Regra atual | Problema | Fix |
|---|---|---|
| `_IDOR_RE` — casa qualquer `/{api}/{numeric_id}` | Não exclui paths com `/public/` | Adicionar `(?!.*?/public/)` negative lookahead |
| `_AUTH_BYPASS_RE` — `/admin\|/internal\|/config` | `/v1/config` é path legítimo em muitas APIs | Restringir a `/admin/config`, `/internal/config` |
| `_INFO_DISCLOSURE_RE` — `password\|secret\|token` | Casa tokens em cookies do *request*, não response | Aplicar regex somente no `body_text` (response), não em `all_text` |
| Não existe | `session_replay_no_masking` | Detectar `capture_enabled=true` + `maskSelector=[]` |
| Não existe | `oauth_implicit_flow` | Detectar `response_type=id_token` em response body |
| Não existe | `binary_blob` em postData | Detectar arrays de bytes comprimidos (rrweb events) |

### 2.3 Estratégia para expandir vocabulário sem zero-shot

Como os modelos são `text-to-classification` e não temos hardware para `zero-shot-classification`, a expansão tem dois caminhos:

**Caminho A — Regras determinísticas em `_classify_har_entry`** (custo zero, implementação imediata):

Novas detecções baseadas em regex/JSON inspection que complementam os scores do SecureBERT. O SecureBERT continua sendo o backbone para textos de CVE/advisory. As regras cobrem os padrões específicos de HAR que ele não conhece.

**Caminho B — Keyword injection no texto enviado ao SecureBERT** (custo zero, médio prazo):

Antes de chamar `nlp.analyze_text(text)`, enriquecer o texto com termos do vocabulário de segurança que o modelo conhece:

```python
# Antes: text = "session-replay config capture_enabled maskSelector"
# Depois:
def _enrich_text_for_encoder(url: str, body: str, findings: list) -> str:
    enriched = body
    if "session-replay" in url and "capture_enabled" in body:
        enriched += " user activity recording privacy leak data capture"
    if "response_type=id_token" in body:
        enriched += " oauth implicit flow token exposure deprecated insecure"
    if "maskSelector" in body and "[]" in body:
        enriched += " sensitive data unmasked user input recording"
    return enriched
```

Isso mapeia terminologia proprietária para o vocabulário que o SecureBERT já conhece, sem retreinar.

---

## 3. Plano de Implementação

### 3.1 `parsers.py` — mudanças no `_classify_har_entry`

#### Fix 1: `_IDOR_RE` — excluir paths públicos

```python
# ANTES
_IDOR_RE = re.compile(
    r"/(?:api|v\d+)/[^?#]*?/(\d{4,}|UUID_PATTERN)",
    re.I,
)

# DEPOIS
_IDOR_RE = re.compile(
    r"/(?:api|v\d+)/(?!(?:[^?#]*/)?public/)[^?#]*?/(\d{4,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    re.I,
)
```

#### Fix 2: `_AUTH_BYPASS_RE` — não disparar em `/v1/config` genérico

```python
# ANTES: dispara em qualquer /config
if status == 200 and any(p in url for p in [
    "/admin", "/internal", "/manage", "/config", ...
])

# DEPOIS: excluir config endpoints de frontend (session-replay, feature flags)
_FRONTEND_CONFIG_PATHS = {
    "/session-replay/", "/hublytics/", "/firealarm/",
    "/feature-flags/", "/treatments/", "/config?api_key=",
}

if status == 200 and any(p in url for p in ["/admin", "/internal", "/manage", ...]):
    if not any(fp in url for fp in _FRONTEND_CONFIG_PATHS):
        findings.append("auth_bypass")
        risk = max(risk, 8.5)
```

#### Fix 3: `_INFO_DISCLOSURE_RE` — só no response body

```python
# ANTES
all_text = f"{url} {req_body} {body_text}"
if _INFO_DISCLOSURE_RE.search(body_text):  # já estava certo no body_text

# Problema: pii_exposure usa all_text
if _PII_RE.search(body_text) and "authorization" not in req_headers:
    # body_text já é correto — mas verificar que req_body não polui
```

#### Fix 4: Novos detectores

```python
# Detector: session replay sem masking
_SESSION_REPLAY_BODY_RE = re.compile(
    r'"capture_enabled"\s*:\s*true',
    re.I,
)
_MASK_EMPTY_RE = re.compile(
    r'"maskSelector"\s*:\s*\[\s*\]',
    re.I,
)

# Detector: OAuth implicit flow
_OAUTH_IMPLICIT_RE = re.compile(
    r'response_type[="]id_token',
    re.I,
)

# Detector: binary blob (rrweb)
_RRWEB_BINARY_RE = re.compile(
    r'"events"\s*:\s*\["',
    re.I,
)

# Detector: UTK no path
_UTK_PATH_RE = re.compile(
    r'/(?:threads|conversations)/utk/[0-9a-f]{32}',
    re.I,
)
```

Adições no corpo de `_classify_har_entry`:

```python
# Session replay PII risk
if _SESSION_REPLAY_BODY_RE.search(body_text) and _MASK_EMPTY_RE.search(body_text):
    findings.append("session_replay_no_masking")
    risk = max(risk, 5.8)

# OAuth implicit flow (deprecated)
if _OAUTH_IMPLICIT_RE.search(body_text):
    findings.append("oauth_implicit_flow")
    risk = max(risk, 6.8)

# Binary blob in postData (rrweb session replay upload)
if _RRWEB_BINARY_RE.search(req_body):
    findings.append("binary_blob_upload")
    risk = max(risk, 3.0)  # Low — telemetria, não exfiltração de dados

# UTK enumeration candidate
if _UTK_PATH_RE.search(url):
    findings.append("tracking_id_in_path")
    risk = max(risk, 4.5)
```

### 3.2 `parsers.py` — `_recover_chunk` + campos novos no record

```python
def parse_har(path: str) -> Generator[Record, None, None]:
    # ... existing code ...
    yield {
        # ... existing fields ...
        # NOVOS
        "has_binary_blob":  bool(_RRWEB_BINARY_RE.search(req.get("postData", {}).get("text", ""))),
        "binary_blob_type": "rrweb_compressed" if "session-replay" in url else None,
        "blob_size_bytes":  req.get("bodySize", 0),
        "oauth_nonce":      _extract_oauth_nonce(content.get("text", "")),
        "oauth_provider":   _extract_oauth_provider(url),
        "signup_events":    _parse_hublytics_events(req.get("postData", {}).get("text", "")),
    }
```

Funções auxiliares:

```python
def _extract_oauth_nonce(body: str) -> str | None:
    m = re.search(r'"nonce"\s*:\s*"([^"]+)"', body)
    return m.group(1) if m else None

def _extract_oauth_provider(url: str) -> str | None:
    for p in ("google", "apple", "microsoft"):
        if p in url:
            return p
    return None

def _parse_hublytics_events(body: str) -> list[str]:
    if not body or "hublytics_account_id" not in body:
        return []
    try:
        events = json.loads(body) if body.startswith("[") else []
        return [e.get("what_event", "") for e in events if e.get("what_event")]
    except Exception:
        return []
```

### 3.3 `enricher.py` — `enrich_from_har` — keyword injection

```python
def enrich_from_har(self, path: str) -> None:
    for rec in parse_har(path):
        # ... existing node creation ...

        # Keyword injection para o SecureBERT reconhecer domínios novos
        text = _enrich_har_text_for_encoder(
            url=rec["url"],
            findings=rec["findings"],
            resp_body=rec.get("resp_body", ""),
        )
        result = self.nlp.analyze_text(text) if text else None

        self.graph.enrich_node(
            node_id,
            # novos campos
            has_binary_blob  = rec["has_binary_blob"],
            binary_blob_type = rec["binary_blob_type"],
            oauth_nonce      = rec["oauth_nonce"],
            oauth_provider   = rec["oauth_provider"],
            signup_events    = rec["signup_events"],
            # existentes
            ai_risk_score    = result.risk_score if result else rec["risk"],
            ai_category      = result.attack_category if result else (rec["findings"][0] if rec["findings"] else "recon"),
        )


def _enrich_har_text_for_encoder(url: str, findings: list, resp_body: str) -> str:
    """
    Mapeia terminologia proprietária de HAR para o vocabulário
    que o SecureBERT conhece via seus dados de treino (CVEs, advisories).
    Evita zero-shot — apenas enriquece o input de texto.
    """
    parts = []

    if "session-replay" in url:
        parts.append("user activity recording session capture privacy")
        if "capture_enabled" in resp_body:
            parts.append("sensitive user data collection monitoring")

    if "oauth_implicit_flow" in findings:
        parts.append("oauth token exposure implicit grant deprecated insecure authentication")

    if "session_replay_no_masking" in findings:
        parts.append("personal data unmasked user input recording GDPR privacy violation")

    if "binary_blob_upload" in findings:
        parts.append("compressed binary data upload telemetry session recording")

    if "tracking_id_in_path" in findings:
        parts.append("user identifier enumeration tracking key path traversal information disclosure")

    if "csrf_missing" in findings:
        parts.append("cross site request forgery missing token state binding")

    return " ".join(parts) if parts else resp_body[:500]
```

### 3.4 VulnGraph — novos campos no schema

Adicionar ao node schema em `vuln_graph.py` e documentar no README:

| Campo novo | Tipo | Fonte | Descrição |
|---|---|---|---|
| `has_binary_blob` | `bool` | parsers.py | postData contém blob binário (rrweb/comprimido) |
| `binary_blob_type` | `str` | parsers.py | `"rrweb_compressed"` / `"binary_opaque"` |
| `blob_size_bytes` | `int` | parsers.py | Tamanho do blob em bytes |
| `oauth_nonce` | `str` | parsers.py | Nonce de OAuth flow extraído da response |
| `oauth_provider` | `str` | parsers.py | `"google"` / `"apple"` / `"microsoft"` |
| `signup_events` | `list[str]` | parsers.py | Eventos do hublytics (`pageview`, `signup initiated`, …) |
| `ai_encoder_text` | `str` | enricher.py | Texto enriquecido enviado ao SecureBERT (debug) |

---

## 4. CVSS Summary — Findings Corrigidos

| Finding | Categoria Atribuída | Score Atribuído | Categoria Correta | CVSS Vector Correto | Score Correto | Δ |
|---|---|---|---|---|---|---|
| session-replay/config | `auth_bypass` | 8.5 CRITICAL | `privacy_misconfiguration` | `AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N` | **5.8 MEDIUM** | -2.7 |
| conversations-visitor | `info_disclosure` | 7.0 HIGH | `tracking_id_enumeration` | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | **5.3 MEDIUM** | -1.7 |
| login-api/google/init | `info_disclosure` | 7.0 HIGH | `oauth_implicit_flow` | `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N` | **6.8 MEDIUM** | -0.2 |
| livechat/bot/10122865 | `idor_candidate` | 6.0 MEDIUM | `false_positive` (provável) | N/A (precisa teste manual) | **0.0–5.3** | -0.7 a -6.0 |

> **Nota sobre o Finding 3:** embora o delta seja pequeno (-0.2), a *categoria* errada impede que o relatório mencione OAuth Implicit Flow como achado autônomo, que tem maior valor em bug bounty que `info_disclosure` genérico.

---

## 5. Próximos Passos (Superfícies a Explorar)

Com base no HAR, as superfícies prioritárias antes de implementar as features são:

1. **OAuth Implicit Flow** — testar se `response_type=code` é aceito no mesmo endpoint. Se sim, reportar downgrade de implicit para authorization code flow. CVSS potencial: 7.5 HIGH
2. **UTK enumeration** — trocar `dccd48b9c97f4e65a3471a2a38386957` por um UTK aleatório. Se 200, testar UTK incrementado. Mede o espaço de IDs
3. **Bot ID enumeration** — `GET /bots/public/bot/{10122864}/welcomeMessages` — confirma ou descarta IDOR
4. **Session replay opt-out** — verificar se `capture_enabled` pode ser alterado via request manipulation (parameter tampering no `session_id`)
5. **CSRF no OAuth init** — enviar POST `/google/init` sem cookies, verificar se retorna nonce (confirma ausência de CSRF binding)

---

*Gerado por análise estática do `app.hubspot-burp.har` — 30 requests, 4 findings. Ferramenta: AI Pentest Framework · SecureBERT · CodeBERT · GraphCodeBERT.*

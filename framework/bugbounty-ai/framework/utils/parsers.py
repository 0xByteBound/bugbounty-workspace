"""
framework/utils/parsers.py
One parser per recon-tool format.
Each parser is a generator that yields normalised dicts.
"""
import json
import re
from pathlib import Path
from typing import Generator, Dict, Any
import defusedxml.ElementTree as ET


# ── Type alias ──────────────────────────────────────────────
Record = Dict[str, Any]


# ════════════════════════════════════════════════════════════
# 1. Nuclei  →  *.jsonl  (one JSON object per line)
# ════════════════════════════════════════════════════════════
def parse_nuclei(path: str) -> Generator[Record, None, None]:
    """
    Yields one dict per Nuclei finding.
    Expected fields: template-id, host, matched-at, severity,
                     name, description, tags, timestamp
    """
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                yield {
                    "template_id":  obj.get("template-id", ""),
                    "host":         obj.get("host", ""),
                    "matched_at":   obj.get("matched-at", ""),
                    "severity":     obj.get("severity", "info").lower(),
                    "name":         obj.get("name", ""),
                    "description":  obj.get("description", ""),
                    "tags":         obj.get("tags", []),
                    "timestamp":    obj.get("timestamp", ""),
                    "_source":      "nuclei",
                }
            except json.JSONDecodeError:
                continue


# ════════════════════════════════════════════════════════════
# 2. Nmap  →  *.xml  (nmap -oX)
# ════════════════════════════════════════════════════════════
def parse_nmap(path: str) -> Generator[Record, None, None]:
    """
    Yields one dict per open port found in an nmap XML report.
    """
    tree = ET.parse(path)
    root = tree.getroot()

    for host in root.findall("host"):
        addr_el = host.find("address[@addrtype='ipv4']")
        ip = addr_el.get("addr", "") if addr_el is not None else ""

        hostnames = [
            hn.get("name", "")
            for hn in host.findall(".//hostname")
        ]

        for port_el in host.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            svc = port_el.find("service") or {}
            scripts = {
                s.get("id"): s.get("output", "")
                for s in port_el.findall("script")
            }

            yield {
                "ip":       ip,
                "hostnames": hostnames,
                "port":     int(port_el.get("portid", 0)),
                "protocol": port_el.get("protocol", "tcp"),
                "service":  getattr(svc, "get", lambda k, d="": d)("name", ""),
                "product":  getattr(svc, "get", lambda k, d="": d)("product", ""),
                "version":  getattr(svc, "get", lambda k, d="": d)("version", ""),
                "banner":   scripts.get("banner", ""),
                "scripts":  scripts,
                "_source":  "nmap",
            }


# ════════════════════════════════════════════════════════════
# 3. HTTPX  →  *.json  (one JSON object per line)
# ════════════════════════════════════════════════════════════
def parse_httpx(path: str) -> Generator[Record, None, None]:
    """
    Yields one dict per HTTP endpoint.
    """
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                yield {
                    "url":            obj.get("url", ""),
                    "status_code":    obj.get("status_code", 0),
                    "title":          obj.get("title", ""),
                    "server":         obj.get("server", ""),
                    "tech":           obj.get("tech", []),
                    "content_length": obj.get("content_length", 0),
                    "location":       obj.get("location", ""),
                    "tls":            obj.get("tls", {}),
                    "_source":        "httpx",
                }
            except json.JSONDecodeError:
                continue


# ════════════════════════════════════════════════════════════
# 4. Wayback / GAU  →  *.txt  (one URL per line)
# ════════════════════════════════════════════════════════════
def parse_wayback(path: str) -> Generator[Record, None, None]:
    """
    Yields one dict per archived URL.
    Automatically extracts query parameter names.
    """
    _param_re = re.compile(r"[?&]([^=&]+)=")

    with open(path) as fh:
        for line in fh:
            url = line.strip()
            if not url or not url.startswith("http"):
                continue
            params = _param_re.findall(url)
            yield {
                "url":    url,
                "params": params,
                "_source": "wayback",
            }


# ════════════════════════════════════════════════════════════
# 5. JavaScript files  →  raw source text
# ════════════════════════════════════════════════════════════
def parse_js(path: str) -> Record:
    """
    Returns a single dict with the raw JS source.
    GraphCodeBERT consumes the full text.
    """
    text = Path(path).read_text(errors="replace")
    return {
        "path":    path,
        "content": text,
        "_source": "js",
    }


# ════════════════════════════════════════════════════════════
# 6. CVE JSON  →  NVD API response format
# ════════════════════════════════════════════════════════════
def parse_cve(path: str) -> Generator[Record, None, None]:
    """
    Parses NVD API v2.0 response JSON.
    Yields one dict per CVE vulnerability item.
    """
    with open(path) as fh:
        data = json.load(fh)

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        desc = " ".join(
            d["value"]
            for d in cve.get("descriptions", [])
            if d.get("lang") == "en"
        )
        metrics = cve.get("metrics", {})
        cvss_score = 0.0
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                cvss_score = (
                    metrics[key][0]
                    .get("cvssData", {})
                    .get("baseScore", 0.0)
                )
                break

        yield {
            "cve_id":      cve.get("id", ""),
            "description": desc,
            "cvss_score":  cvss_score,
            "published":   cve.get("published", ""),
            "references":  [r["url"] for r in cve.get("references", [])],
            "_source":     "cve",
        }


# ════════════════════════════════════════════════════════════
# 7. Log files  →  *.log  (text, line-by-line)
# ════════════════════════════════════════════════════════════
# Common patterns to flag in logs
_SUSPICIOUS_LOG_RE = re.compile(
    r"(union[\s+]select|<script|eval\(|\.\.\/|cmd=|exec\(|"
    r"passwd|/etc/shadow|base64|javascript:|data:text)",
    re.IGNORECASE,
)

def parse_log(path: str) -> Generator[Record, None, None]:
    """
    Yields suspicious log lines with context.
    """
    with open(path, errors="replace") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.rstrip()
            if _SUSPICIOUS_LOG_RE.search(line):
                yield {
                    "line":    lineno,
                    "content": line,
                    "path":    path,
                    "_source": "log",
                }


# ════════════════════════════════════════════════════════════
# 8. HAR (Burp/Caido export)  →  *.har
# ════════════════════════════════════════════════════════════

# Patterns para detectar categorias em requests/responses autenticados
_IDOR_RE = re.compile(
    r"/(?:api|v\d+)/[^?#]*?/(\d{4,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    re.I,
)
_AUTH_BYPASS_RE = re.compile(
    r"(401|403)\s|WWW-Authenticate:|Authorization\s*required",
    re.I,
)
_INFO_DISCLOSURE_RE = re.compile(
    r"(password|secret|token|api_key|private_key|ssn|credit.?card"
    r"|stack.?trace|exception|traceback|debug|internal.?error"
    r"|X-Internal|X-Backend|X-Server|X-Debug)",
    re.I,
)
_CSRF_RE = re.compile(
    r"(csrf|xsrf|authenticity.token|_token)",
    re.I,
)
_MASS_ASSIGN_RE = re.compile(
    r"(role|admin|is_admin|privilege|permission|group_id|user_id"
    r"|account_type|verified|active|status)[\s]*[=:]\s*['\"]?\w",
    re.I,
)
_PII_RE = re.compile(
    r"(\bemail\b|\bphone\b|\baddress\b|\bfirst.?name\b|\blast.?name\b"
    r"|\bbirthday\b|\bpassport\b|\bssn\b|\bcpf\b|\bnif\b)",
    re.I,
)
_SENSITIVE_HEADERS = {
    "x-internal", "x-backend", "x-server", "x-debug",
    "x-powered-by", "x-aspnet-version", "x-runtime",
    "x-request-id", "x-envoy-upstream-service-time",
    "server", "via", "x-cache", "x-amz-cf-id",
}


def _classify_har_entry(req: dict, resp: dict) -> dict:
    """
    Analisa um par request/response e retorna labels de segurança.
    """
    url         = req.get("url", "")
    method      = req.get("method", "GET")
    status      = resp.get("status", 0)
    req_headers = {h["name"].lower(): h["value"] for h in req.get("headers", [])}
    resp_headers= {h["name"].lower(): h["value"] for h in resp.get("headers", [])}
    body_text   = resp.get("content", {}).get("text", "") or ""
    req_body    = req.get("postData", {}).get("text", "") or ""
    all_text    = f"{url} {req_body} {body_text}"

    findings = []
    risk     = 0.0

    # IDOR — ID numérico ou UUID em endpoint de API
    if _IDOR_RE.search(url) and method in ("GET", "PUT", "PATCH", "DELETE"):
        findings.append("idor_candidate")
        risk = max(risk, 6.0)

    # Auth bypass — resposta 200 em endpoint que deveria ser autenticado
    if status == 200 and any(p in url for p in [
        "/admin", "/internal", "/manage", "/config",
        "/api/private", "/api/internal", "/debug",
    ]):
        findings.append("auth_bypass")
        risk = max(risk, 8.5)

    # Information disclosure — dados sensíveis em response
    if _INFO_DISCLOSURE_RE.search(body_text):
        findings.append("info_disclosure")
        risk = max(risk, 5.0)

    # PII em response sem autenticação
    if _PII_RE.search(body_text) and "authorization" not in req_headers:
        findings.append("pii_exposure")
        risk = max(risk, 7.0)

    # Mass assignment — parâmetros privilegiados no body
    if _MASS_ASSIGN_RE.search(req_body):
        findings.append("mass_assignment")
        risk = max(risk, 7.5)

    # CSRF — ausência de token em POST/PUT/DELETE
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        has_csrf = _CSRF_RE.search(str(req_headers)) or _CSRF_RE.search(req_body)
        if not has_csrf:
            findings.append("csrf_missing")
            risk = max(risk, 5.5)

    # Headers sensíveis expostos
    exposed_headers = [
        h for h in resp_headers
        if h in _SENSITIVE_HEADERS and resp_headers[h]
    ]
    if len(exposed_headers) >= 3:
        findings.append("header_disclosure")
        risk = max(risk, 3.0)

    # Open redirect — Location header com domínio externo
    location = resp_headers.get("location", "")
    if location and not any(d in location for d in ["zooplus", "smartrecruiters", "app.hubspot", "notion.so"]):
        if location.startswith("http") and status in (301, 302, 303, 307, 308):
            findings.append("open_redirect")
            risk = max(risk, 7.0)

    return {
        "findings":        findings,
        "risk":            round(risk, 2),
        "exposed_headers": exposed_headers,
    }


def _load_har_entries(path: str) -> list:
    """
    Loads HAR entries with multiple fallback strategies:
    1. ijson streaming — handles huge / partially-corrupt files entry by entry
    2. json.load on cleaned text — catches invalid control characters
    3. regex extraction — last-resort recovery of individual entry objects
    """
    # Strategy 1: ijson streaming (best for large / truncated files)
    try:
        import ijson  # type: ignore
        entries = []
        with open(path, "rb") as fh:
            try:
                for entry in ijson.items(fh, "log.entries.item"):
                    entries.append(entry)
                if entries:
                    return entries
            except Exception:
                pass
            fh.seek(0)
            try:
                for entry in ijson.items(fh, "entries.item"):
                    entries.append(entry)
                if entries:
                    return entries
            except Exception:
                pass
    except ImportError:
        pass  # ijson not installed — continue to next strategy

    # Strategy 2: json.load after stripping invalid control characters
    try:
        with open(path, errors="replace") as fh:
            raw = fh.read()
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", raw)
        data = json.loads(cleaned)
        return data.get("log", data).get("entries", [])
    except json.JSONDecodeError:
        pass

    # Strategy 3: regex-based recovery — extract individual entry objects
    import logging
    logging.getLogger(__name__).warning(
        f"[parse_har] Full parse failed for {path!r}; "
        "attempting regex-based entry recovery."
    )
    entries = []
    try:
        with open(path, errors="replace") as fh:
            raw = fh.read()
        for m in re.finditer(r'\{"startedDateTime"', raw):
            start = m.start()
            depth, i = 0, start
            while i < len(raw):
                if raw[i] == "{":
                    depth += 1
                elif raw[i] == "}":
                    depth -= 1
                    if depth == 0:
                        try:
                            entries.append(json.loads(raw[start : i + 1]))
                        except json.JSONDecodeError:
                            pass
                        break
                i += 1
    except Exception:
        pass

    return entries


def parse_har(path: str) -> Generator[Record, None, None]:
    """
    Parses Burp Suite / Caido HAR export.
    Yields one enriched dict per HTTP entry with security labels.
    Resilient to truncated / malformed HAR files via multi-strategy loading.
    """
    entries = _load_har_entries(path)

    for entry in entries:
        req  = entry.get("request", {})
        resp = entry.get("response", {})
        url  = req.get("url", "")

        # Ignora recursos estáticos
        if any(url.endswith(ext) for ext in [
            ".png", ".jpg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".css",
        ]):
            continue

        # Ignora domínios irrelevantes
        if not any(d in url for d in [
            "zooplus", "smartrecruiters", "clinch", "simscale", "app.hubspot", "notion.so"
        ]):
            continue

        req_headers  = {h["name"]: h["value"] for h in req.get("headers", [])}
        resp_headers = {h["name"]: h["value"] for h in resp.get("headers", [])}
        content      = resp.get("content", {})
        classification = _classify_har_entry(req, resp)

        yield {
            # Request
            "url":          url,
            "method":       req.get("method", ""),
            "req_headers":  req_headers,
            "req_body":     req.get("postData", {}).get("text", ""),
            "req_cookies":  {c["name"]: c["value"] for c in req.get("cookies", [])},
            # Response
            "status_code":  resp.get("status", 0),
            "resp_headers": resp_headers,
            "resp_body":    content.get("text", ""),
            "mime_type":    content.get("mimeType", ""),
            # Security labels
            "findings":     classification["findings"],
            "risk":         classification["risk"],
            "exposed_headers": classification["exposed_headers"],
            # Auth context
            "is_authenticated": bool(
                req_headers.get("Cookie") or
                req_headers.get("Authorization")
            ),
            "timestamp":    entry.get("startedDateTime", ""),
            "_source":      "har",
        }


# ════════════════════════════════════════════════════════════
# 9. Payload files  →  *.txt  (one payload per line)
# ════════════════════════════════════════════════════════════
def parse_payloads(path: str) -> Generator[Record, None, None]:
    """
    Yields one dict per payload line.
    """
    with open(path, errors="replace") as fh:
        for line in fh:
            payload = line.strip()
            if payload and not payload.startswith("#"):
                yield {
                    "payload": payload,
                    "_source": "payload",
                }

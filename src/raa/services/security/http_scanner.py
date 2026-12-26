"""Native Pure-Python HTTP Template Vulnerability Scanner & Replay/Fuzzer.

Replaces external Nuclei / Burp / Hetty downloads with a native, SSRF-safe
httpx async engine for mobile backend API auditing.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

import httpx

from raa.errors import EngineUnavailableError, InvalidArgumentsError
from raa.services.security.osv_intel import validate_external_https_url

_TIMEOUT = 10.0

BUILTIN_HTTP_TEMPLATES: tuple[dict[str, Any], ...] = (
    {
        "id": "exposed-env-file",
        "path": "/.env",
        "method": "GET",
        "severity": "CRITICAL",
        "match_any": ("APP_KEY=", "DB_PASSWORD=", "AWS_ACCESS_KEY_ID=", "SECRET_KEY="),
        "title": "Exposed .env Environment File",
    },
    {
        "id": "exposed-git-head",
        "path": "/.git/HEAD",
        "method": "GET",
        "severity": "HIGH",
        "match_any": ("ref: refs/heads/",),
        "title": "Exposed Git Repository HEAD",
    },
    {
        "id": "spring-actuator-env",
        "path": "/actuator/env",
        "method": "GET",
        "severity": "HIGH",
        "match_any": ("propertySources", "activeProfiles"),
        "title": "Exposed Spring Boot Actuator /env",
    },
    {
        "id": "swagger-openapi-exposed",
        "path": "/swagger.json",
        "method": "GET",
        "severity": "LOW",
        "match_any": ('"swagger"', '"openapi"', '"paths"'),
        "title": "Publicly Exposed Swagger/OpenAPI Spec",
    },
    {
        "id": "graphql-introspection",
        "path": "/graphql",
        "method": "POST",
        "json_body": {"query": "{__schema{types{name}}}"},
        "severity": "MEDIUM",
        "match_any": ('"__schema"', '"types"'),
        "title": "GraphQL Introspection Enabled",
    },
)

_DEFAULT_FUZZ_PAYLOADS: tuple[dict[str, Any], ...] = (
    {"name": "idor_alt_id", "query_override": {"id": "2"}, "header_override": {}},
    {
        "name": "admin_bypass_header",
        "query_override": {},
        "header_override": {"X-Original-URL": "/admin"},
    },
    {"name": "sqli_probe", "query_override": {"q": "' OR '1'='1"}, "header_override": {}},
    {"name": "xss_reflection", "query_override": {"q": "<raa-probe-xss>"}, "header_override": {}},
)


async def scan_http_templates(
    *,
    base_url: str,
    custom_templates: list[dict[str, Any]] | None = None,
    check_security_headers: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Scan an HTTPS target with built-in Nuclei-style templates & header/CORS checks."""
    validated_base = validate_external_https_url(base_url).rstrip("/") + "/"
    templates = list(BUILTIN_HTTP_TEMPLATES)
    if custom_templates:
        if len(custom_templates) > 25:
            raise InvalidArgumentsError("custom_templates cannot exceed 25 entries.")
        templates.extend(custom_templates)

    findings: list[dict[str, Any]] = []
    probes_run = 0

    try:
        async with httpx.AsyncClient(
            timeout=_TIMEOUT,
            transport=transport,
            follow_redirects=False,
            headers={"User-Agent": "RAA-HTTP-Scanner/4.0"},
        ) as client:
            if check_security_headers:
                probes_run += 1
                root_resp = await client.get(
                    validated_base,
                    headers={"Origin": "https://evil.example.com"},
                )
                hdrs = {k.lower(): v for k, v in root_resp.headers.items()}
                acao = hdrs.get("access-control-allow-origin", "")
                acac = hdrs.get("access-control-allow-credentials", "").lower()
                if acao in {"*", "https://evil.example.com"} and acac == "true":
                    findings.append(
                        {
                            "template_id": "cors-arbitrary-origin-credentials",
                            "severity": "HIGH",
                            "title": "Permissive CORS with Credentials Enabled",
                            "url": validated_base,
                            "status_code": root_resp.status_code,
                            "evidence": f"ACAO={acao}, ACAC={acac}",
                        }
                    )
                missing = [
                    h
                    for h in (
                        "strict-transport-security",
                        "x-content-type-options",
                        "content-security-policy",
                    )
                    if h not in hdrs
                ]
                if missing:
                    findings.append(
                        {
                            "template_id": "missing-security-headers",
                            "severity": "LOW",
                            "title": "Missing Recommended HTTP Security Headers",
                            "url": validated_base,
                            "status_code": root_resp.status_code,
                            "evidence": ", ".join(missing),
                        }
                    )

            for tpl in templates:
                rel_path = str(tpl.get("path") or "/").lstrip("/")
                target = urljoin(validated_base, rel_path)
                method = str(tpl.get("method") or "GET").upper()
                if method not in {"GET", "POST", "HEAD", "OPTIONS"}:
                    raise InvalidArgumentsError(f"Unsupported template HTTP method: {method}")
                probes_run += 1
                resp = await client.request(
                    method,
                    target,
                    json=tpl.get("json_body"),
                )
                body_text = resp.text[:16384]
                match_any = [str(m) for m in (tpl.get("match_any") or [])]
                if resp.status_code < 400 and any(m in body_text for m in match_any):
                    findings.append(
                        {
                            "template_id": str(tpl.get("id") or "custom-template"),
                            "severity": str(tpl.get("severity") or "MEDIUM").upper(),
                            "title": str(tpl.get("title") or "Template Match"),
                            "url": target,
                            "status_code": resp.status_code,
                            "evidence": f"Matched template marker on HTTP {resp.status_code}",
                        }
                    )
    except httpx.HTTPError as exc:
        raise EngineUnavailableError(
            f"HTTP template scan failed: {exc}",
            hint="Verify target reachability and HTTPS availability.",
        ) from exc

    return {
        "target": validated_base,
        "probes_run": probes_run,
        "finding_count": len(findings),
        "findings": findings,
    }


def _merge_url_params(url: str, extra_params: dict[str, str]) -> str:
    if not extra_params:
        return url
    parsed = urlparse(url)
    sep = "&" if parsed.query else ""
    new_query = f"{parsed.query}{sep}{urlencode(extra_params)}"
    return urlunparse(parsed._replace(query=new_query))


async def replay_and_fuzz_http(
    *,
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    query_params: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    fuzz_payloads: list[dict[str, Any]] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Replay an HTTPS request and run baseline-diffed parameter/header mutations."""
    validated_url = validate_external_https_url(url)
    clean_method = method.upper().strip()
    if clean_method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
        raise InvalidArgumentsError(f"Unsupported HTTP method: {method}")

    base_headers = dict(headers or {})
    base_params = dict(query_params or {})
    mutations = list(fuzz_payloads) if fuzz_payloads is not None else list(_DEFAULT_FUZZ_PAYLOADS)
    if len(mutations) > 25:
        raise InvalidArgumentsError("fuzz_payloads cannot exceed 25 entries.")

    results: list[dict[str, Any]] = []
    anomalies = 0

    try:
        async with httpx.AsyncClient(
            timeout=_TIMEOUT,
            transport=transport,
            follow_redirects=False,
        ) as client:
            t0 = time.perf_counter()
            base_url_with_params = _merge_url_params(validated_url, base_params)
            base_resp = await client.request(
                clean_method,
                base_url_with_params,
                headers=base_headers,
                json=json_body,
            )
            base_ms = round((time.perf_counter() - t0) * 1000, 2)
            base_len = len(base_resp.content)

            for mut in mutations:
                m_name = str(mut.get("name") or "mutation")
                m_query = {
                    **base_params,
                    **{str(k): str(v) for k, v in (mut.get("query_override") or {}).items()},
                }
                m_headers = {
                    **base_headers,
                    **{str(k): str(v) for k, v in (mut.get("header_override") or {}).items()},
                }
                m_url = _merge_url_params(validated_url, m_query)

                mt0 = time.perf_counter()
                m_resp = await client.request(
                    clean_method,
                    m_url,
                    headers=m_headers,
                    json=mut.get("json_body", json_body),
                )
                m_ms = round((time.perf_counter() - mt0) * 1000, 2)
                m_len = len(m_resp.content)
                status_changed = m_resp.status_code != base_resp.status_code
                reflected = "<raa-probe-xss>" in m_resp.text
                len_delta = m_len - base_len
                is_anomaly = (
                    status_changed or reflected or abs(len_delta) > max(128, int(base_len * 0.25))
                )
                if is_anomaly:
                    anomalies += 1
                results.append(
                    {
                        "mutation": m_name,
                        "status_code": m_resp.status_code,
                        "status_changed": status_changed,
                        "length_bytes": m_len,
                        "length_delta": len_delta,
                        "latency_ms": m_ms,
                        "xss_reflected": reflected,
                        "anomaly_detected": is_anomaly,
                    }
                )
    except httpx.HTTPError as exc:
        raise EngineUnavailableError(
            f"HTTP replay/fuzz failed: {exc}",
            hint="Check target URL reachability.",
        ) from exc

    return {
        "target_url": validated_url,
        "method": clean_method,
        "baseline": {
            "status_code": base_resp.status_code,
            "length_bytes": base_len,
            "latency_ms": base_ms,
        },
        "mutations_tested": len(results),
        "anomaly_count": anomalies,
        "results": results,
    }

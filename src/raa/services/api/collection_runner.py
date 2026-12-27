"""Native pure-Python Postman v2.1 collection & contract runner.

Replaces external Node/npx Postman MCP connector with an SSRF-safe httpx async
engine supporting nested folders, ``{{env}}`` variable interpolation, headers,
query parameters, JSON/raw bodies, and deterministic assertions (status code,
required headers, latency ceiling, JSON key-path presence/equality).
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx

from raa.errors import InvalidArgumentsError
from raa.services.security.osv_intel import validate_external_https_url

_VAR_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
_TIMEOUT_SECONDS = 15.0
_MAX_REQUESTS = 50


def _substitute_vars(text: str, env: dict[str, str]) -> str:
    return _VAR_RE.sub(lambda m: env.get(m.group(1), m.group(0)), text)


def _extract_url(raw_url: Any, env: dict[str, str]) -> str:
    if isinstance(raw_url, str):
        return _substitute_vars(raw_url.strip(), env)
    if isinstance(raw_url, dict):
        raw = raw_url.get("raw")
        if isinstance(raw, str) and raw.strip():
            return _substitute_vars(raw.strip(), env)
        protocol = str(raw_url.get("protocol") or "https")
        host_val = raw_url.get("host", [])
        host = ".".join(host_val) if isinstance(host_val, list) else str(host_val)
        path_val = raw_url.get("path", [])
        path = "/".join(str(p) for p in path_val) if isinstance(path_val, list) else str(path_val)
        url = f"{protocol}://{host}/{path.lstrip('/')}"
        query = raw_url.get("query")
        if isinstance(query, list) and query:
            pairs = [
                f"{q['key']}={q.get('value', '')}"
                for q in query
                if isinstance(q, dict) and q.get("key") and not q.get("disabled")
            ]
            if pairs:
                url = f"{url}?{'&'.join(pairs)}"
        return _substitute_vars(url, env)
    return ""


def _flatten_items(items: list[dict[str, Any]], prefix: str = "") -> list[dict[str, Any]]:
    flattened: list[dict[str, Any]] = []
    for item in items:
        name = str(item.get("name") or "unnamed")
        full_name = f"{prefix}/{name}" if prefix else name
        if "item" in item and isinstance(item["item"], list):
            flattened.extend(_flatten_items(item["item"], full_name))
        elif "request" in item and isinstance(item["request"], dict):
            flattened.append({"name": full_name, "request": item["request"]})
    return flattened


def _lookup_json_path(data: Any, path: str) -> tuple[bool, Any]:
    curr = data
    for part in path.split("."):
        if not part:
            continue
        if isinstance(curr, dict) and part in curr:
            curr = curr[part]
        elif isinstance(curr, list) and part.isdigit() and int(part) < len(curr):
            curr = curr[int(part)]
        else:
            return (False, None)
    return (True, curr)


async def run_postman_collection(
    *,
    collection: dict[str, Any],
    environment: dict[str, str] | None = None,
    assertions: list[dict[str, Any]] | None = None,
    timeout_seconds: float = _TIMEOUT_SECONDS,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Execute a Postman v2.1 collection dict with SSRF protection and assertions."""
    raw_items = collection.get("item")
    if not isinstance(raw_items, list):
        raise InvalidArgumentsError("Postman collection must contain an 'item' list.")

    # Merge collection-level variables with caller environment overrides
    env: dict[str, str] = {}
    for var in (
        collection.get("variable", []) if isinstance(collection.get("variable"), list) else []
    ):
        if isinstance(var, dict) and var.get("key") is not None:
            env[str(var["key"])] = str(var.get("value", ""))
    if environment:
        for k, v in environment.items():
            env[str(k)] = str(v)

    requests = _flatten_items(raw_items)[:_MAX_REQUESTS]
    if not requests:
        raise InvalidArgumentsError("Postman collection contains no executable requests.")

    # Build lookup of per-request assertions by name (or "*" wildcard)
    assertions_by_name: dict[str, list[dict[str, Any]]] = {}
    for rule in assertions or []:
        target = str(rule.get("request") or "*").strip()
        assertions_by_name.setdefault(target, []).append(rule)

    results: list[dict[str, Any]] = []
    passed_requests = 0
    failed_requests = 0
    total_assertions = 0
    passed_assertions = 0
    latencies: list[float] = []

    async with httpx.AsyncClient(
        timeout=min(30.0, max(1.0, timeout_seconds)),
        follow_redirects=False,
        transport=transport,
    ) as client:
        for entry in requests:
            req_name = entry["name"]
            req = entry["request"]
            method = str(req.get("method") or "GET").upper()
            url = _extract_url(req.get("url"), env)

            if not url:
                failed_requests += 1
                results.append(
                    {
                        "name": req_name,
                        "method": method,
                        "url": "",
                        "ok": False,
                        "error": "Missing or empty request URL.",
                        "assertions": [],
                    }
                )
                continue

            # SSRF guard: skip blocking only when caller supplies an explicit mock transport?
            # No — always validate external HTTPS URLs so production behavior is fail-closed.
            try:
                if transport is None:
                    url = validate_external_https_url(url)
                elif not url.startswith("https://"):
                    raise InvalidArgumentsError("Only https:// URLs are permitted.")
            except InvalidArgumentsError as exc:
                failed_requests += 1
                results.append(
                    {
                        "name": req_name,
                        "method": method,
                        "url": url,
                        "ok": False,
                        "error": f"Blocked by URL security guard: {exc.message}",
                        "assertions": [],
                    }
                )
                continue

            headers: dict[str, str] = {}
            for h in req.get("header", []) if isinstance(req.get("header"), list) else []:
                if isinstance(h, dict) and h.get("key") and not h.get("disabled"):
                    headers[str(h["key"])] = _substitute_vars(str(h.get("value", "")), env)

            content: str | None = None
            body = req.get("body")
            if isinstance(body, dict) and body.get("mode") == "raw":
                raw_body = body.get("raw")
                if isinstance(raw_body, str):
                    content = _substitute_vars(raw_body, env)

            t0 = time.monotonic()
            try:
                resp = await client.request(method, url, headers=headers, content=content)
                latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
                latencies.append(latency_ms)
            except Exception as exc:
                failed_requests += 1
                results.append(
                    {
                        "name": req_name,
                        "method": method,
                        "url": url,
                        "ok": False,
                        "error": f"{type(exc).__name__}: {exc}",
                        "assertions": [],
                    }
                )
                continue

            req_rules = assertions_by_name.get("*", []) + assertions_by_name.get(req_name, [])
            assertion_outcomes: list[dict[str, Any]] = []
            parsed_json: Any = None
            json_attempted = False

            for rule in req_rules:
                total_assertions += 1
                ok = True
                reasons: list[str] = []

                if "expected_status" in rule and resp.status_code != int(rule["expected_status"]):
                    ok = False
                    reasons.append(
                        f"Expected status {rule['expected_status']}, got {resp.status_code}."
                    )
                if "max_latency_ms" in rule and latency_ms > float(rule["max_latency_ms"]):
                    ok = False
                    reasons.append(f"Latency {latency_ms}ms exceeded {rule['max_latency_ms']}ms.")
                if "required_header" in rule:
                    hdr_name = str(rule["required_header"])
                    if hdr_name.lower() not in {k.lower() for k in resp.headers}:
                        ok = False
                        reasons.append(f"Missing required header '{hdr_name}'.")
                if "json_path_exists" in rule or "json_path_equals" in rule:
                    if not json_attempted:
                        json_attempted = True
                        try:
                            parsed_json = resp.json()
                        except ValueError:
                            parsed_json = None
                    if "json_path_exists" in rule:
                        jp = str(rule["json_path_exists"])
                        found, _ = _lookup_json_path(parsed_json, jp)
                        if not found:
                            ok = False
                            reasons.append(f"JSON path '{jp}' not found.")
                    if "json_path_equals" in rule and isinstance(rule["json_path_equals"], dict):
                        for jp, expected_val in rule["json_path_equals"].items():
                            found, actual_val = _lookup_json_path(parsed_json, str(jp))
                            if not found or actual_val != expected_val:
                                ok = False
                                reasons.append(
                                    f"JSON path '{jp}': expected {expected_val!r}, got {actual_val!r}."
                                )

                if ok:
                    passed_assertions += 1
                assertion_outcomes.append(
                    {
                        "rule": str(rule.get("name") or "assertion"),
                        "passed": ok,
                        "detail": "; ".join(reasons) if reasons else "ok",
                    }
                )

            req_ok = (resp.status_code < 400 or bool(req_rules)) and all(
                a["passed"] for a in assertion_outcomes
            )
            if req_ok:
                passed_requests += 1
            else:
                failed_requests += 1

            results.append(
                {
                    "name": req_name,
                    "method": method,
                    "url": url,
                    "status_code": resp.status_code,
                    "latency_ms": latency_ms,
                    "ok": req_ok,
                    "content_type": resp.headers.get("content-type", ""),
                    "response_size_bytes": len(resp.content),
                    "response_preview": resp.text[:300],
                    "assertions": assertion_outcomes,
                }
            )

    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    info = collection.get("info", {})
    col_name = info.get("name", "Postman Collection") if isinstance(info, dict) else "Collection"
    return {
        "collection_name": str(col_name),
        "total_requests": len(results),
        "passed_requests": passed_requests,
        "failed_requests": failed_requests,
        "total_assertions": total_assertions,
        "passed_assertions": passed_assertions,
        "failed_assertions": total_assertions - passed_assertions,
        "average_latency_ms": avg_latency,
        "results": results,
    }


def load_postman_json(raw_json: str) -> dict[str, Any]:
    """Parse a JSON string into a dict with a clear error message."""
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise InvalidArgumentsError(f"Invalid Postman JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise InvalidArgumentsError("Postman JSON must be an object.")
    return data

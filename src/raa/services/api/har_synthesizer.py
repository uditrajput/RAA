"""Pure-Python HAR-to-OpenAPI & Auth/Pagination Pattern Synthesizer.

Ingests HTTP Archive (.har) captures from Charles, Mitmproxy, Chrome DevTools,
or Android WebView, filters static/telemetry noise, infers authentication and
pagination patterns (with token redaction), and synthesizes an OpenAPI 3.1 spec.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from raa.domain.api import OpenAPISpec
from raa.errors import InvalidArgumentsError, InvalidArtifactError
from raa.services.security.secret_scanner import redact_secret
from raa.utils.ids import new_id
from raa.utils.time import utc_now

_MAX_HAR_BYTES = 32 * 1024 * 1024

_STATIC_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".css",
        ".map",
    }
)
_NOISE_HOST_SUFFIXES = (
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "facebook.net",
    "crashlytics.com",
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_INT_RE = re.compile(r"^\d+$")
_PAGINATION_PARAMS = frozenset(
    {"page", "per_page", "limit", "offset", "cursor", "next_token", "page_size"}
)
_AUTH_HEADERS = ("authorization", "x-api-key", "x-auth-token", "x-csrf-token", "cookie")


def _normalize_path(raw_path: str) -> tuple[str, list[str]]:
    segments = [s for s in raw_path.split("/") if s]
    norm: list[str] = []
    path_params: list[str] = []
    for seg in segments:
        if _INT_RE.match(seg) or _UUID_RE.match(seg):
            pname = "id" if "id" not in path_params else f"id_{len(path_params) + 1}"
            path_params.append(pname)
            norm.append(f"{{{pname}}}")
        else:
            norm.append(seg)
    return "/" + "/".join(norm), path_params


def ingest_har_and_synthesize(
    *,
    har_path: str | Path | None = None,
    har_data: dict[str, Any] | None = None,
    project_id: str = "har_import",
    title: str = "Synthesized HAR API",
    version: str = "1.0.0",
) -> dict[str, Any]:
    """Parse a HAR capture, filter noise, infer auth/pagination, and build an OpenAPISpec."""
    if har_data is not None:
        parsed_har = har_data
    elif har_path is not None:
        p = Path(har_path)
        if not p.is_file():
            raise InvalidArgumentsError(f"HAR file not found: {p}")
        if p.stat().st_size > _MAX_HAR_BYTES:
            raise InvalidArtifactError("HAR file exceeds 32 MiB safety limit.")
        try:
            parsed_har = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise InvalidArtifactError(f"Invalid HAR JSON: {exc}") from exc
    else:
        raise InvalidArgumentsError("Provide either har_path or har_data.")

    log = parsed_har.get("log") if isinstance(parsed_har, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise InvalidArtifactError("HAR payload missing log.entries array.")

    paths: dict[str, dict[str, Any]] = {}
    servers_seen: list[str] = []
    auth_schemes: dict[str, str] = {}
    pagination_detected: set[str] = set()
    kept_entries = 0
    filtered_noise = 0

    for entry in entries[:2000]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url_str = str(req.get("url") or "")
        method = str(req.get("method") or "GET").lower()
        if not url_str.startswith(("http://", "https://")):
            continue

        parsed_url = urlparse(url_str)
        host = (parsed_url.hostname or "").lower()
        ext = Path(parsed_url.path).suffix.lower()
        if ext in _STATIC_EXTENSIONS or any(host.endswith(sfx) for sfx in _NOISE_HOST_SUFFIXES):
            filtered_noise += 1
            continue

        kept_entries += 1
        origin = f"{parsed_url.scheme}://{parsed_url.netloc}"
        if origin not in servers_seen:
            servers_seen.append(origin)

        for hdr in req.get("headers") or []:
            if not isinstance(hdr, dict):
                continue
            hname = str(hdr.get("name") or "").lower()
            hval = str(hdr.get("value") or "")
            if hname in _AUTH_HEADERS and hval:
                if hname == "authorization" and hval.lower().startswith("bearer "):
                    auth_schemes["bearer_auth"] = f"Bearer {redact_secret(hval[7:].strip())}"
                else:
                    auth_schemes[hname] = redact_secret(hval)

        query_map = parse_qs(parsed_url.query, keep_blank_values=True)
        for qk in query_map:
            if qk.lower() in _PAGINATION_PARAMS:
                pagination_detected.add(qk)

        norm_path, path_params = _normalize_path(parsed_url.path)
        parameters: list[dict[str, Any]] = [
            {"name": pp, "in": "path", "required": True, "schema": {"type": "string"}}
            for pp in path_params
        ]
        for qk in sorted(query_map):
            parameters.append(
                {"name": qk, "in": "query", "required": False, "schema": {"type": "string"}}
            )

        status_code = str(resp.get("status") or 200)
        op_id = re.sub(r"[^a-zA-Z0-9_]+", "_", f"{method}_{norm_path}").strip("_")
        paths.setdefault(norm_path, {})[method] = {
            "operationId": op_id or f"{method}_root",
            "parameters": parameters,
            "responses": {
                status_code: {
                    "description": f"Observed HTTP {status_code} response",
                    "content": {"application/json": {"example": {"status": "ok"}}},
                }
            },
        }

    spec = OpenAPISpec(
        spec_id=new_id("spec"),
        project_id=project_id,
        title=title,
        version=version,
        servers=[{"url": s} for s in servers_seen[:5]],
        paths=paths,
        components={},
        raw_yaml=json.dumps(
            {"openapi": "3.1.0", "info": {"title": title, "version": version}, "paths": paths}
        ),
        generated_at=utc_now(),
    )

    return {
        "spec": spec,
        "entries_total": len(entries),
        "entries_kept": kept_entries,
        "noise_filtered": filtered_noise,
        "endpoint_count": sum(len(v) for v in paths.values()),
        "servers": servers_seen,
        "auth_patterns_detected": auth_schemes,
        "pagination_params_detected": sorted(pagination_detected),
    }

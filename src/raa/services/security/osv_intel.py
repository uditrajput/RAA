"""Pure-Python OSV/Google Play SDK Vulnerability Audit & Native OSINT Intel.

Provides zero-download native implementations for:
1. Maven/Gradle/SDK coordinate extraction & OSV + Google Play SDK Index audit.
2. Native Web Search via HTTPS (DuckDuckGo / custom SearXNG) with SSRF protection.
3. Native Threat Intelligence IOC lookup (Abuse.ch MalwareBazaar & URLhaus).
"""

from __future__ import annotations

import html
import ipaddress
import re
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from raa.errors import EngineUnavailableError, InvalidArgumentsError

_MAX_RESPONSE_BYTES = 1024 * 1024
_TIMEOUT_SECONDS = 12.0

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}$"
)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_DDG_LINK_RE = re.compile(
    r'<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
    re.DOTALL | re.IGNORECASE,
)
_DDG_SNIPPET_RE = re.compile(
    r'<a[^>]*class="result__snippet"[^>]*>(.*?)</a>',
    re.DOTALL | re.IGNORECASE,
)

# Curated offline Android SDK / Maven advisory & Google Play SDK Index baseline
_OFFLINE_SDK_ADVISORIES: dict[str, dict[str, Any]] = {
    "org.apache.logging.log4j:log4j-core": {
        "max_vulnerable_prefix": ("2.0", "2.17.0"),
        "cve": "CVE-2021-44228",
        "severity": "CRITICAL",
        "cvss": 10.0,
        "play_sdk_status": "OUTDATED_CRITICAL",
        "summary": "Log4j2 JNDI remote code execution vulnerability (Log4Shell).",
    },
    "com.squareup.okhttp3:okhttp": {
        "max_vulnerable_prefix": ("3.0", "4.9.2"),
        "cve": "CVE-2021-0341 / CVE-2023-3635",
        "severity": "HIGH",
        "cvss": 7.5,
        "play_sdk_status": "UPDATE_RECOMMENDED",
        "summary": "OkHttp GzipSource / TLS hostname verification vulnerabilities in older 3.x/4.x releases.",
    },
    "com.alibaba:fastjson": {
        "max_vulnerable_prefix": ("1.0", "1.2.83"),
        "cve": "CVE-2022-25845",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "play_sdk_status": "DEPRECATED_UNSAFE",
        "summary": "Fastjson AutoType deserialization RCE vulnerability.",
    },
    "com.google.code.gson:gson": {
        "max_vulnerable_prefix": ("2.0", "2.8.9"),
        "cve": "CVE-2022-25647",
        "severity": "HIGH",
        "cvss": 7.5,
        "play_sdk_status": "UPDATE_RECOMMENDED",
        "summary": "Gson deserialization DoS via crafted JSON in versions prior to 2.8.9.",
    },
    "com.google.android.play:core": {
        "max_vulnerable_prefix": ("1.0", "1.10.3"),
        "cve": "PLAY-SDK-DEPRECATED",
        "severity": "MEDIUM",
        "cvss": 5.0,
        "play_sdk_status": "DEPRECATED_SPLIT_LIBRARIES",
        "summary": "Legacy Play Core monolithic SDK deprecated; migrate to modular Play Feature/Review/Update SDKs.",
    },
    "com.facebook.android:facebook-android-sdk": {
        "max_vulnerable_prefix": ("4.0", "16.0.0"),
        "cve": "PLAY-SDK-DATA-SAFETY",
        "severity": "MEDIUM",
        "cvss": 5.3,
        "play_sdk_status": "DATA_SAFETY_REVIEW_REQUIRED",
        "summary": "Legacy Facebook Android SDK requires Play Data Safety disclosure & SDK >= 16.x.",
    },
}


def validate_external_https_url(url: str) -> str:
    """Enforce HTTPS-only external URLs and block SSRF targets (loopback/private/link-local)."""
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise InvalidArgumentsError(
            "Only HTTPS URLs with a valid host are allowed for external network requests."
        )
    host = (parsed.hostname or "").strip().lower()
    if (
        not host
        or host in {"localhost", "127.0.0.1", "::1"}
        or host.endswith((".local", ".internal"))
    ):
        raise InvalidArgumentsError(f"Blocked internal/local hostname: {host}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    ):
        raise InvalidArgumentsError(f"Blocked non-public IP address: {host}")
    return url.strip()


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", ver)[:4]]
    return tuple(nums) if nums else (0,)


def extract_maven_coordinates_from_apk(apk_path: str | Path) -> list[dict[str, str]]:
    """Extract Maven group:artifact:version coordinates from APK META-INF files."""
    p = Path(apk_path)
    if not p.is_file():
        raise InvalidArgumentsError(f"APK file not found: {p}")
    if not zipfile.is_zipfile(p):
        raise InvalidArgumentsError(f"Not a valid APK/ZIP archive: {p.name}")

    coords: dict[tuple[str, str], str] = {}
    with zipfile.ZipFile(p, "r") as zf:
        for idx, info in enumerate(zf.infolist()):
            if idx >= 5000 or info.is_dir() or info.file_size > 262144:
                continue
            name = info.filename
            if name.startswith("META-INF/") and name.endswith(".version"):
                stem = Path(name).stem
                raw_ver = zf.read(name).decode("utf-8", errors="ignore").strip().splitlines()[0:1]
                if raw_ver and "_" in stem:
                    group, _, artifact = stem.partition("_")
                    coords[(group, artifact)] = raw_ver[0].strip()
            elif name.startswith("META-INF/maven/") and name.endswith("pom.properties"):
                text = zf.read(name).decode("utf-8", errors="ignore")
                kv: dict[str, str] = {}
                for line in text.splitlines():
                    if "=" in line and not line.lstrip().startswith("#"):
                        k, _, v = line.partition("=")
                        kv[k.strip()] = v.strip()
                if {"groupId", "artifactId", "version"} <= kv.keys():
                    coords[(kv["groupId"], kv["artifactId"])] = kv["version"]

    return [
        {"group": g, "artifact": a, "version": v, "coordinate": f"{g}:{a}:{v}"}
        for (g, a), v in sorted(coords.items())
    ]


async def audit_dependencies_and_sdks(
    *,
    apk_path: str | Path | None = None,
    dependencies: list[dict[str, str]] | None = None,
    online: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Audit Android Maven/SDK dependencies against offline Play SDK/CVE DB and optional OSV API."""
    coords: list[dict[str, str]] = []
    if apk_path is not None:
        coords.extend(extract_maven_coordinates_from_apk(apk_path))
    if dependencies:
        for dep in dependencies:
            g = str(dep.get("group") or "").strip()
            a = str(dep.get("artifact") or "").strip()
            v = str(dep.get("version") or "").strip()
            if g and a and v:
                coords.append(
                    {"group": g, "artifact": a, "version": v, "coordinate": f"{g}:{a}:{v}"}
                )

    findings: list[dict[str, Any]] = []
    for item in coords:
        key = f"{item['group']}:{item['artifact']}"
        adv = _OFFLINE_SDK_ADVISORIES.get(key)
        if adv is not None:
            cur_v = _parse_version_tuple(item["version"])
            fix_v = _parse_version_tuple(adv["max_vulnerable_prefix"][1])
            if cur_v < fix_v:
                findings.append(
                    {
                        "source": "offline_play_sdk_index",
                        "coordinate": item["coordinate"],
                        "cve": adv["cve"],
                        "severity": adv["severity"],
                        "cvss": adv["cvss"],
                        "play_sdk_status": adv["play_sdk_status"],
                        "summary": adv["summary"],
                    }
                )

    osv_queried = False
    if online and coords:
        osv_queried = True
        queries = [
            {
                "package": {"name": f"{c['group']}:{c['artifact']}", "ecosystem": "Maven"},
                "version": c["version"],
            }
            for c in coords[:100]
        ]
        try:
            async with httpx.AsyncClient(
                timeout=_TIMEOUT_SECONDS,
                transport=transport,
                follow_redirects=False,
            ) as client:
                resp = await client.post(
                    "https://api.osv.dev/v1/querybatch", json={"queries": queries}
                )
                resp.raise_for_status()
                payload = resp.json()
        except httpx.HTTPError as exc:
            raise EngineUnavailableError(
                f"OSV API query failed: {exc}",
                hint="Retry with online=False for offline SDK/CVE analysis or verify network connectivity.",
            ) from exc

        results = payload.get("results", []) if isinstance(payload, dict) else []
        for idx, res in enumerate(results):
            if idx >= len(coords) or not isinstance(res, dict):
                continue
            for vuln in res.get("vulns", [])[:10]:
                findings.append(
                    {
                        "source": "osv.dev",
                        "coordinate": coords[idx]["coordinate"],
                        "cve": vuln.get("id", "OSV-UNKNOWN"),
                        "severity": "HIGH",
                        "cvss": 7.5,
                        "play_sdk_status": "OSV_VULNERABLE",
                        "summary": str(
                            vuln.get("summary") or vuln.get("details") or "OSV advisory match"
                        )[:240],
                    }
                )

    return {
        "dependencies_discovered": len(coords),
        "dependencies": coords,
        "osv_online_queried": osv_queried,
        "finding_count": len(findings),
        "findings": findings,
    }


async def native_web_search(
    *,
    query: str,
    max_results: int = 5,
    searxng_url: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Perform native HTTPS web search via DuckDuckGo or validated SearXNG instance."""
    clean_query = query.strip()
    if len(clean_query) < 2 or len(clean_query) > 300:
        raise InvalidArgumentsError("query must be between 2 and 300 characters.")
    if max_results < 1 or max_results > 20:
        raise InvalidArgumentsError("max_results must be between 1 and 20.")

    results: list[dict[str, str]] = []
    engine_used = "duckduckgo_html"

    try:
        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            transport=transport,
            follow_redirects=False,
            headers={"User-Agent": "RAA-OSINT/4.0"},
        ) as client:
            if searxng_url:
                validated = validate_external_https_url(searxng_url)
                engine_used = "searxng_json"
                resp = await client.get(
                    validated,
                    params={"q": clean_query, "format": "json"},
                )
                resp.raise_for_status()
                data = resp.json()
                for item in (data.get("results") or [])[:max_results]:
                    results.append(
                        {
                            "title": str(item.get("title") or "").strip(),
                            "url": str(item.get("url") or "").strip(),
                            "snippet": str(item.get("content") or "").strip()[:300],
                        }
                    )
            else:
                resp = await client.get(
                    "https://html.duckduckgo.com/html/",
                    params={"q": clean_query},
                )
                resp.raise_for_status()
                body = resp.text[:_MAX_RESPONSE_BYTES]
                links = _DDG_LINK_RE.findall(body)
                snippets = _DDG_SNIPPET_RE.findall(body)
                for idx, (href, raw_title) in enumerate(links[:max_results]):
                    title = html.unescape(_HTML_TAG_RE.sub("", raw_title)).strip()
                    snip = (
                        html.unescape(_HTML_TAG_RE.sub("", snippets[idx])).strip()
                        if idx < len(snippets)
                        else ""
                    )
                    results.append({"title": title, "url": href, "snippet": snip[:300]})
    except httpx.HTTPError as exc:
        raise EngineUnavailableError(
            f"Native web search failed: {exc}",
            hint="Check network access or retry later.",
        ) from exc

    return {
        "query": clean_query,
        "engine": engine_used,
        "result_count": len(results),
        "results": results,
    }


async def native_threat_intel_lookup(
    *,
    indicator: str,
    indicator_type: str = "auto",
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Query Abuse.ch MalwareBazaar / URLhaus for hash, URL, or domain reputation."""
    ioc = indicator.strip()
    if not ioc or len(ioc) > 512:
        raise InvalidArgumentsError("indicator must be between 1 and 512 characters.")

    kind = indicator_type.lower().strip()
    if kind == "auto":
        if _SHA256_RE.match(ioc) or _MD5_RE.match(ioc):
            kind = "hash"
        elif ioc.lower().startswith("https://"):
            kind = "url"
        elif _DOMAIN_RE.match(ioc):
            kind = "domain"
        else:
            raise InvalidArgumentsError(
                "Could not auto-detect indicator type. Provide a valid SHA256/MD5 hash, HTTPS URL, or domain."
            )

    if kind == "url":
        validate_external_https_url(ioc)
    elif kind == "hash" and not (_SHA256_RE.match(ioc) or _MD5_RE.match(ioc)):
        raise InvalidArgumentsError("Hash indicator must be a valid MD5 or SHA256 hex digest.")
    elif kind == "domain" and not _DOMAIN_RE.match(ioc):
        raise InvalidArgumentsError("Domain indicator must be a valid DNS hostname.")
    elif kind not in {"hash", "url", "domain"}:
        raise InvalidArgumentsError("indicator_type must be one of: auto, hash, url, domain.")

    try:
        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            transport=transport,
            follow_redirects=False,
        ) as client:
            if kind == "hash":
                provider = "abuse_ch_malwarebazaar"
                resp = await client.post(
                    "https://mb-api.abuse.ch/api/v1/",
                    data={"query": "get_info", "hash": ioc},
                )
            elif kind == "url":
                provider = "abuse_ch_urlhaus"
                resp = await client.post(
                    "https://urlhaus-api.abuse.ch/v1/url/",
                    data={"url": ioc},
                )
            else:
                provider = "abuse_ch_urlhaus"
                resp = await client.post(
                    "https://urlhaus-api.abuse.ch/v1/host/",
                    data={"host": ioc},
                )
            resp.raise_for_status()
            data = resp.json()
    except httpx.HTTPError as exc:
        raise EngineUnavailableError(
            f"Threat intel lookup failed: {exc}",
            hint="Verify outbound HTTPS connectivity or retry later.",
        ) from exc

    query_status = (
        str(data.get("query_status") or "unknown") if isinstance(data, dict) else "unknown"
    )
    malicious = query_status in {"ok", "is_listed", "listed"}
    return {
        "indicator": ioc,
        "indicator_type": kind,
        "provider": provider,
        "query_status": query_status,
        "malicious_match": malicious,
        "details": data if isinstance(data, dict) else {},
    }
